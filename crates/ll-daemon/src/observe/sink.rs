//! OBS Wave 5 (`SPEC §8`): the local structured JSONL sink — one complete
//! JSON object per line (`OBS-LOG-001`), fd-relative and append-only.
//!
//! # Failure isolation (`OBS-ARCH-001`, rollout row 5)
//!
//! The sink NEVER propagates a failure into a domain path: every fallible
//! operation folds into self-health counters (`OBS-LOG-005`) and the
//! [`JsonlSink::health`] projection; a broken disk degrades observability,
//! never control. Failure reporting is rate-limited by design — the sink
//! counts every failure but only *transitions* health state, so a failing
//! disk cannot recurse into a failure storm of its own (`OBS-LOG-006`).
//!
//! # Why fd-relative (the P6/P7 TOCTOU scar, third instantiation guard)
//!
//! Both prior phases' cross-family SHO passes caught path-based
//! check-then-use writers being re-instantiated in NEW modules
//! (`profiles/store.rs` at P6, the P7 vault/store writers). This sink is a
//! NEW writer in exactly that class, so it starts from the scar-hardened
//! design instead of rediscovering it: the log directory is pinned ONCE via
//! [`crate::persist::fdio::pin_directory`] (every component
//! `openat(O_DIRECTORY | O_NOFOLLOW)`), the directory fd is tightened to
//! `0700` and the active file is opened `openat(O_NOFOLLOW | O_APPEND |
//! O_CREAT, 0600)` relative to that pinned inode — private modes are in
//! force BEFORE the first write (`OBS-LOG-008`), and a post-pin symlink
//! swap cannot redirect a single byte.
//!
//! # Rotation (`OBS-LOG-007`)
//!
//! Size-triggered, fd-relative `renameat` shift (`observe.jsonl` →
//! `observe.1.jsonl` → …), retention bounded by a hard file count: the
//! oldest rotated file is unlinked once the bound is reached. All renames
//! happen inside the pinned directory fd, so rotation is atomic with
//! respect to the directory inode.
//!
//! Nothing in production constructs a sink yet — staged enablement is
//! Wave 7 (`SPEC §18` row 5: "Disable sinks/listener; control unaffected").

use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use ll_observe::aggregate::SinkHealth;
use ll_observe::ObservationRecord;
use rustix::fs::{fchmod, fstat, openat, renameat, unlinkat, AtFlags, Mode, OFlags};
use rustix::io::Errno;

use crate::persist::fdio::{pin_directory, FdIoError};

/// The active structured-log filename inside the sink directory.
pub const ACTIVE_FILE_NAME: &str = "observe.jsonl";

/// Default size threshold (bytes) at which the active file rotates.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Default retention bound: how many ROTATED files are kept alongside the
/// active file (`OBS-LOG-007` — retention bounded by count).
pub const DEFAULT_MAX_ROTATED_FILES: usize = 4;

/// Hard ceiling on the retention bound. Rotation shifts the whole window
/// with one `renameat` per slot, so an unclamped configured value would
/// turn one rotation into an unbounded syscall storm (Wave-7 review
/// finding: every sibling bound is clamped — this one must be too).
pub const MAX_ROTATED_FILES_CEILING: usize = 1024;

/// The sink refused to come up (construction-time only; a constructed sink
/// never returns an error from [`JsonlSink::append`] — it degrades).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkError {
    /// The log directory could not be pinned (symlinked component, missing
    /// ancestor, permissions).
    Directory(String),
    /// The active log file could not be opened fd-relative.
    OpenActive(String),
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(reason) => write!(f, "observe sink: log directory refused: {reason}"),
            Self::OpenActive(reason) => write!(f, "observe sink: active file refused: {reason}"),
        }
    }
}

impl std::error::Error for SinkError {}

impl From<FdIoError> for SinkError {
    fn from(err: FdIoError) -> Self {
        match err {
            FdIoError::UnsafeTarget { path } => {
                Self::Directory(format!("{path}: symlink/non-directory refused"))
            }
            FdIoError::Io { path, reason, .. } => Self::Directory(format!("{path}: {reason}")),
        }
    }
}

/// The outcome of one [`JsonlSink::append`] call. `#[must_use]` so a caller
/// that WANTS to ignore it does so visibly — but nothing here is an error
/// type: a failed append is already fully accounted inside the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "inspect or explicitly discard the append outcome"]
pub enum SinkWrite {
    /// The record was written (and the file may have rotated first).
    Written,
    /// The write failed; counted in [`JsonlSink::write_failures`], health
    /// is now [`SinkHealth::Degraded`], the record is lost (loss is visible
    /// through the counters — `OBS-MET-007`).
    Failed,
}

/// Append-only, fd-relative, bounded-rotation JSONL sink.
#[derive(Debug)]
pub struct JsonlSink {
    dir_fd: OwnedFd,
    dir_display: PathBuf,
    active: Option<File>,
    active_bytes: u64,
    max_file_bytes: u64,
    max_rotated_files: usize,
    written_total: u64,
    write_failures: u64,
    rotations: u64,
    rotation_failures: u64,
}

impl JsonlSink {
    /// Pins `dir` (creating missing components at mode `0700`), tightens
    /// the pinned directory itself to `0700`, and opens the active file at
    /// mode `0600` — all before any record can be written (`OBS-LOG-008`).
    ///
    /// # Errors
    ///
    /// Returns [`SinkError::Directory`] if the directory cannot be pinned
    /// or tightened, or [`SinkError::OpenActive`] if the active file cannot
    /// be opened fd-relative (e.g. a symlink squats on its name).
    pub fn create(dir: &Path, max_file_bytes: u64, max_rotated_files: usize) -> Result<Self, SinkError> {
        let dir_fd = pin_directory(dir, true)?;
        fchmod(&dir_fd, Mode::from(0o700))
            .map_err(|errno| SinkError::Directory(format!("{}: fchmod 0700: {errno}", dir.display())))?;
        let mut sink = Self {
            dir_fd,
            dir_display: dir.to_path_buf(),
            active: None,
            active_bytes: 0,
            max_file_bytes: max_file_bytes.max(1),
            max_rotated_files: max_rotated_files.min(MAX_ROTATED_FILES_CEILING),
            written_total: 0,
            write_failures: 0,
            rotations: 0,
            rotation_failures: 0,
        };
        sink.open_active().map_err(SinkError::OpenActive)?;
        Ok(sink)
    }

    /// [`Self::create`] with the default size/retention bounds.
    ///
    /// # Errors
    ///
    /// Same conditions as [`Self::create`].
    pub fn create_default(dir: &Path) -> Result<Self, SinkError> {
        Self::create(dir, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_ROTATED_FILES)
    }

    /// Serializes `record` as one JSON line and appends it (`OBS-LOG-001`).
    /// Rotates first if the active file has reached the size bound. Never
    /// returns an error: failure is counted, health degrades, control is
    /// unaffected (`OBS-ARCH-001`).
    pub fn append(&mut self, record: &ObservationRecord) -> SinkWrite {
        // A record that cannot serialize is a programming defect, but the
        // sink still refuses to panic on it: count and degrade.
        let Ok(mut line) = serde_json::to_vec(record) else {
            self.write_failures += 1;
            return SinkWrite::Failed;
        };
        line.push(b'\n');
        // Never rotate an EMPTY active file: a single record larger than
        // the bound still gets written (size is best-effort per record;
        // loss is never traded for it), and an empty rotation slot would
        // burn the retention window on nothing.
        if self.active_bytes > 0
            && self.active_bytes.saturating_add(line.len() as u64) > self.max_file_bytes
        {
            self.rotate();
        }
        if self.active.is_none() {
            // A previous failure dropped the handle — try once per append
            // to come back (self-healing, but each attempt is bounded to
            // one syscall chain; no retry storm — OBS-LOG-006).
            if let Err(_reason) = self.open_active() {
                self.write_failures += 1;
                return SinkWrite::Failed;
            }
        }
        let Some(file) = self.active.as_mut() else {
            self.write_failures += 1;
            return SinkWrite::Failed;
        };
        if file.write_all(&line).and_then(|()| file.flush()).is_ok() {
            self.active_bytes += line.len() as u64;
            self.written_total += 1;
            SinkWrite::Written
        } else {
            // Drop the handle: the next append re-opens fd-relative
            // rather than hammering a wedged descriptor (OBS-LOG-005).
            self.active = None;
            self.write_failures += 1;
            SinkWrite::Failed
        }
    }

    /// The sink's own health projection (`OBS-MET-007`): `Healthy` until a
    /// write or rotation has ever failed, then `Degraded` (sticky — loss
    /// happened; the counters say how much).
    #[must_use]
    pub fn health(&self) -> SinkHealth {
        if self.write_failures == 0 && self.rotation_failures == 0 {
            SinkHealth::Healthy
        } else {
            SinkHealth::Degraded
        }
    }

    /// Records successfully written since construction.
    #[must_use]
    pub fn written_total(&self) -> u64 {
        self.written_total
    }

    /// Appends that failed (each one is a lost record — visible loss).
    #[must_use]
    pub fn write_failures(&self) -> u64 {
        self.write_failures
    }

    /// Completed size-triggered rotations.
    #[must_use]
    pub fn rotations(&self) -> u64 {
        self.rotations
    }

    /// Rotation attempts that failed (the sink keeps appending to the
    /// oversized active file rather than losing records — size bound is
    /// best-effort under failure, loss is not).
    #[must_use]
    pub fn rotation_failures(&self) -> u64 {
        self.rotation_failures
    }

    /// The rotated filename for slot `n` (1 = newest rotated).
    fn rotated_name(n: usize) -> String {
        format!("observe.{n}.jsonl")
    }

    /// Opens (creating if absent) the active file fd-relative to the pinned
    /// directory: `O_NOFOLLOW` refuses a symlink squatting on the name,
    /// `O_APPEND` keeps concurrent daemon restarts from clobbering, mode
    /// `0600` is set at creation — never widened later (`OBS-LOG-008`).
    fn open_active(&mut self) -> Result<(), String> {
        let flags = OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&self.dir_fd, ACTIVE_FILE_NAME, flags, Mode::from(0o600)).map_err(|errno| {
            format!("{}/{ACTIVE_FILE_NAME}: {errno}", self.dir_display.display())
        })?;
        // fstat the JUST-OPENED fd (never a second name lookup): the size
        // seed and the write target are provably the same inode.
        let size = fstat(&fd).map_or(0, |st| st.st_size.unsigned_abs());
        self.active = Some(File::from(fd));
        self.active_bytes = size;
        Ok(())
    }

    /// Shifts the rotation window one slot (`observe.(n).jsonl` →
    /// `observe.(n+1).jsonl`, oldest unlinked at the retention bound) and
    /// renames the active file into slot 1 — every operation fd-relative to
    /// the pinned directory. On any failure: counts it, keeps the current
    /// active file open, and appends continue (loss never trades for size).
    fn rotate(&mut self) {
        if self.max_rotated_files == 0 {
            // Retention bound zero: truncate-by-unlink, keep no history.
            self.active = None;
            if unlinkat(&self.dir_fd, ACTIVE_FILE_NAME, AtFlags::empty()).is_err() {
                self.rotation_failures += 1;
            } else {
                self.rotations += 1;
            }
            if self.open_active().is_err() {
                self.rotation_failures += 1;
            }
            return;
        }
        // Drop the oldest slot if occupied, then shift newest-last so no
        // rename ever lands on an occupied name.
        let oldest = Self::rotated_name(self.max_rotated_files);
        match unlinkat(&self.dir_fd, oldest.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => {
                self.rotation_failures += 1;
                return;
            }
        }
        for n in (1..self.max_rotated_files).rev() {
            let from = Self::rotated_name(n);
            let to = Self::rotated_name(n + 1);
            match renameat(&self.dir_fd, from.as_str(), &self.dir_fd, to.as_str()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => {
                    self.rotation_failures += 1;
                    return;
                }
            }
        }
        self.active = None; // close before renaming the inode out from under it
        match renameat(&self.dir_fd, ACTIVE_FILE_NAME, &self.dir_fd, Self::rotated_name(1).as_str()) {
            Ok(()) | Err(Errno::NOENT) => {
                self.rotations += 1;
            }
            Err(_) => {
                self.rotation_failures += 1;
            }
        }
        if self.open_active().is_err() {
            self.rotation_failures += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_observe::{Level, ObservationRecord, Outcome, Phase, RecordBuilder};

    use super::{JsonlSink, SinkError, SinkHealth, SinkWrite, ACTIVE_FILE_NAME};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-daemon-observe-sink-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("create scratch dir: {err}"));
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn record(operation: &str) -> ObservationRecord {
        RecordBuilder::new(1, 1, Level::Info, Phase::P2, "sink-test", operation, Outcome::Ok)
            .expect("valid record")
            .build()
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    // ---- construction: modes are private BEFORE the first write ----------

    #[test]
    fn create_pins_the_directory_and_opens_the_active_file() {
        let dir = scratch_dir("create");
        let logs = dir.join("logs");
        let sink = JsonlSink::create_default(&logs).expect("creates");
        assert!(logs.join(ACTIVE_FILE_NAME).is_file());
        assert_eq!(sink.written_total(), 0);
        cleanup(&dir);
    }

    #[test]
    fn create_tightens_the_log_directory_to_0700() {
        let dir = scratch_dir("dirmode");
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).expect("pre-create");
        let mut wide = std::fs::metadata(&logs).expect("meta").permissions();
        wide.set_mode(0o755);
        std::fs::set_permissions(&logs, wide).expect("widen");
        let _sink = JsonlSink::create_default(&logs).expect("creates");
        assert_eq!(mode_of(&logs), 0o700, "OBS-LOG-008: parent private before first write");
        cleanup(&dir);
    }

    #[test]
    fn create_opens_the_active_file_at_0600() {
        let dir = scratch_dir("filemode");
        let logs = dir.join("logs");
        let _sink = JsonlSink::create_default(&logs).expect("creates");
        assert_eq!(mode_of(&logs.join(ACTIVE_FILE_NAME)), 0o600);
        cleanup(&dir);
    }

    #[test]
    fn create_refuses_a_symlink_squatting_on_the_active_file_name() {
        let dir = scratch_dir("symlink-active");
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).expect("pre-create");
        let decoy = dir.join("decoy.txt");
        std::fs::write(&decoy, b"decoy").expect("decoy");
        std::os::unix::fs::symlink(&decoy, logs.join(ACTIVE_FILE_NAME)).expect("symlink");
        let err = JsonlSink::create_default(&logs).expect_err("must refuse");
        assert!(matches!(err, SinkError::OpenActive(_)));
        let decoy_after = std::fs::read(&decoy).expect("decoy intact");
        assert_eq!(decoy_after, b"decoy", "the symlink target was never touched");
        cleanup(&dir);
    }

    #[test]
    fn create_refuses_a_symlinked_directory_component() {
        let dir = scratch_dir("symlink-dir");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("real");
        std::os::unix::fs::symlink(&real, dir.join("link")).expect("symlink");
        let err = JsonlSink::create_default(&dir.join("link")).expect_err("must refuse");
        assert!(matches!(err, SinkError::Directory(_)));
        cleanup(&dir);
    }

    #[test]
    fn sink_error_display_messages_are_stable_and_named() {
        let a = SinkError::Directory("d".to_string());
        let b = SinkError::OpenActive("f".to_string());
        assert_eq!(a.to_string(), "observe sink: log directory refused: d");
        assert_eq!(b.to_string(), "observe sink: active file refused: f");
    }

    // ---- appending: one complete JSON object per line ---------------------

    #[test]
    fn append_writes_one_parseable_json_line() {
        let dir = scratch_dir("one-line");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create_default(&logs).expect("creates");
        assert_eq!(sink.append(&record("op.one")), SinkWrite::Written);
        let text = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: ObservationRecord = serde_json::from_str(lines[0]).expect("OBS-LOG-001 round-trip");
        assert_eq!(parsed.operation.as_str(), "op.one");
        cleanup(&dir);
    }

    #[test]
    fn append_accumulates_lines_and_counts_them() {
        let dir = scratch_dir("many-lines");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create_default(&logs).expect("creates");
        for n in 0..5 {
            let op = format!("op.{n}");
            assert_eq!(sink.append(&record(&op)), SinkWrite::Written);
        }
        assert_eq!(sink.written_total(), 5);
        let text = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("read");
        assert_eq!(text.lines().count(), 5);
        cleanup(&dir);
    }

    #[test]
    fn a_recreated_sink_appends_after_existing_content() {
        let dir = scratch_dir("reopen");
        let logs = dir.join("logs");
        let mut first = JsonlSink::create_default(&logs).expect("creates");
        let _write = first.append(&record("op.first"));
        drop(first);
        let mut second = JsonlSink::create_default(&logs).expect("recreates");
        let _write = second.append(&record("op.second"));
        let text = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("read");
        assert_eq!(text.lines().count(), 2, "append mode: restart never clobbers");
        cleanup(&dir);
    }

    #[test]
    fn health_starts_healthy_and_counters_start_zero() {
        let dir = scratch_dir("health");
        let sink = JsonlSink::create_default(&dir.join("logs")).expect("creates");
        assert_eq!(sink.health(), SinkHealth::Healthy);
        assert_eq!(sink.write_failures(), 0);
        assert_eq!(sink.rotations(), 0);
        assert_eq!(sink.rotation_failures(), 0);
        cleanup(&dir);
    }

    // ---- rotation: bounded by size and count ------------------------------

    #[test]
    fn rotation_triggers_at_the_size_bound_and_keeps_old_lines() {
        let dir = scratch_dir("rotate");
        let logs = dir.join("logs");
        // A serialized record is a few hundred bytes; bound at 1 so the
        // SECOND append always rotates first.
        let mut sink = JsonlSink::create(&logs, 1, 4).expect("creates");
        let _w1 = sink.append(&record("op.old"));
        let _w2 = sink.append(&record("op.new"));
        assert_eq!(sink.rotations(), 1);
        let rotated = std::fs::read_to_string(logs.join("observe.1.jsonl")).expect("rotated exists");
        assert!(rotated.contains("op.old"));
        let active = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("active");
        assert!(active.contains("op.new"));
        assert!(!active.contains("op.old"));
        cleanup(&dir);
    }

    #[test]
    fn successive_rotations_shift_the_window() {
        let dir = scratch_dir("shift");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create(&logs, 1, 4).expect("creates");
        for n in 0..3 {
            let op = format!("op.{n}");
            let _w = sink.append(&record(&op));
        }
        assert_eq!(sink.rotations(), 2);
        let newest = std::fs::read_to_string(logs.join("observe.1.jsonl")).expect("slot 1");
        let older = std::fs::read_to_string(logs.join("observe.2.jsonl")).expect("slot 2");
        assert!(newest.contains("op.1"));
        assert!(older.contains("op.0"));
        cleanup(&dir);
    }

    #[test]
    fn retention_is_bounded_the_oldest_rotated_file_is_dropped() {
        let dir = scratch_dir("retention");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create(&logs, 1, 2).expect("creates");
        for n in 0..5 {
            let op = format!("op.{n}");
            let _w = sink.append(&record(&op));
        }
        assert!(logs.join("observe.1.jsonl").is_file());
        assert!(logs.join("observe.2.jsonl").is_file());
        assert!(!logs.join("observe.3.jsonl").exists(), "OBS-LOG-007: retention bound holds");
        cleanup(&dir);
    }

    #[test]
    fn zero_retention_truncates_instead_of_rotating() {
        let dir = scratch_dir("zero-retention");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create(&logs, 1, 0).expect("creates");
        let _w1 = sink.append(&record("op.a"));
        let _w2 = sink.append(&record("op.b"));
        assert!(!logs.join("observe.1.jsonl").exists());
        let active = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("active");
        assert!(active.contains("op.b"));
        assert!(!active.contains("op.a"));
        cleanup(&dir);
    }

    #[test]
    fn rotation_failures_never_lose_the_record() {
        // Force rotation failure by squatting a non-empty DIRECTORY on the
        // slot-1 name with retention 1: the pre-shift unlinkat of the
        // oldest slot fails (EISDIR), rotation aborts, the sink keeps the
        // oversized active file, and the append still lands.
        let dir = scratch_dir("rotate-fail");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create(&logs, 1, 1).expect("creates");
        let _w1 = sink.append(&record("op.keep-1"));
        std::fs::create_dir_all(logs.join("observe.1.jsonl").join("occupied")).expect("squat");
        let second = sink.append(&record("op.keep-2"));
        assert_eq!(second, SinkWrite::Written, "size bound is best-effort; loss is not");
        assert!(sink.rotation_failures() > 0);
        assert_eq!(sink.health(), SinkHealth::Degraded);
        let active = std::fs::read_to_string(logs.join(ACTIVE_FILE_NAME)).expect("active");
        assert!(active.contains("op.keep-1"));
        assert!(active.contains("op.keep-2"));
        cleanup(&dir);
    }

    #[test]
    fn rotated_files_stay_private_0600() {
        let dir = scratch_dir("rotated-mode");
        let logs = dir.join("logs");
        let mut sink = JsonlSink::create(&logs, 1, 4).expect("creates");
        let _w1 = sink.append(&record("op.a"));
        let _w2 = sink.append(&record("op.b"));
        assert_eq!(mode_of(&logs.join("observe.1.jsonl")), 0o600);
        assert_eq!(mode_of(&logs.join(ACTIVE_FILE_NAME)), 0o600);
        cleanup(&dir);
    }

    #[test]
    fn sink_write_outcomes_are_debuggable_and_comparable() {
        assert_eq!(SinkWrite::Written, SinkWrite::Written);
        assert_ne!(SinkWrite::Written, SinkWrite::Failed);
        assert!(!format!("{:?}", SinkWrite::Failed).is_empty());
    }
}
