//! GATE-LL-9 SECURITY (T8.1): an executable STRIDE pass over the five
//! surfaces named by `gates/gate-map.toml`'s `GATE-LL-9` row -- glass
//! modules (`ll-glass`), the integrations installer
//! (`ll-agent::authority::installer`), the daemon socket (`ll-daemon`),
//! bridges (`ll-comms::bridges`), and dispatch (`ll-comms::dispatch`) --
//! plus a tree-wide secrets scan (the P7 `SecretHandle` non-containment
//! convention, `ll-router::adapter`).
//!
//! # Design
//!
//! [`run_stride_pass`] loads each surface's own source tree once (masked
//! two ways, exactly like [`crate::engine`]'s six T0.6 patterns: `full`
//! blanks comments AND string/char-literal content for code-shape checks;
//! `content` blanks only comments, keeping string content visible for
//! checks whose defect signature lives inside a literal) and runs six
//! checks against it -- one per STRIDE category (Spoofing / Tampering /
//! Repudiation / Information Disclosure / Denial of Service / Elevation of
//! Privilege). Every check is either a banned-pattern scan (a marker that
//! must never appear outside test context) or a structural assertion (a
//! marker, or an ordering between two markers, that must be present) --
//! the same two shapes [`crate::patterns`] already uses, applied to five
//! NEW surfaces this crate did not previously scan. `#[cfg(test)]` blocks
//! are exempted the same uniform way [`crate::engine::scan_path`] exempts
//! them (via [`crate::context::test_context_lines`]), so a surface's own
//! test fixtures demonstrating a banned shape are never mistaken for a
//! real defect.
//!
//! [`run_secrets_scan`] is a separate, tree-wide pass (not scoped to the
//! five named surfaces) verifying the P7 `SecretHandle`/`SecretValue`
//! non-containment convention holds everywhere: no `#[derive(Debug)]` on a
//! `Secret`-named type (which would print its raw field contents,
//! defeating the hand-written, redacting `Debug` impl that convention
//! requires), no resolved secret value inlined directly into a receipted
//! `Evidence::new(` call, and no hardcoded provider-key-shaped or
//! PEM-private-key literal anywhere in the tree. Integration-test suites
//! (any file under a `tests/` directory component) are excluded from this
//! walk -- by cargo convention they are non-production code exactly like
//! an inline `#[cfg(test)]` block, and this crate's OWN `tests/stride.rs`
//! necessarily carries seeded-violation fixtures of these exact shapes to
//! prove each check reds; scanning them as production code would be a
//! self-reference false positive of the same kind
//! [`crate::engine`]'s `own_crate_source_tree_is_clean` test already
//! documents for `FocusNextPane`. A real committed secret inside a
//! `tests/` fixture is a genuine residual this scoping does not catch --
//! recorded honestly in `docs/risk-register.md`, never silently dropped.
//!
//! # Ordering-check limitation (honestly disclosed)
//!
//! The two checks that assert one marker must appear *before* another
//! within the same file (Socket/DoS, Socket/EoP, Dispatch/EoP) compare
//! plain TEXTUAL line order, not real control-flow order. This is a
//! deliberate, documented limitation of a lightweight text scanner (the
//! same class of limitation every marker-based check in [`crate::patterns`]
//! already carries): it is sound for this codebase's actual layout (each
//! ordering pair sits inside a single straight-line function body in
//! source order) but would not catch a defect hidden behind, e.g., a
//! function pointer indirection. Tracked as a residual, not silently
//! assumed complete.

use crate::context::test_context_lines;
use crate::mask::{classify_file, mask_comments_only_rust, mask_rust, FileKind};
use crate::text::{find_chars, find_chars_from};
use crate::walker::collect_files;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// One of the six STRIDE threat categories this pass checks every surface
/// against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrideCategory {
    /// An attacker impersonates an identity or fabricates an authorization
    /// token that was never actually granted.
    Spoofing,
    /// Data or control state is modified by a path that bypasses the
    /// component meant to be its sole mutator.
    Tampering,
    /// An action can happen (or be denied) with no auditable trace proving
    /// whether, or how, it happened.
    Repudiation,
    /// Sensitive content (secrets, raw file/command content) is exposed
    /// somewhere it should never reach.
    InformationDisclosure,
    /// A resource can be exhausted or a component made to hang/block
    /// indefinitely.
    DenialOfService,
    /// A component gains a capability (process execution, an external
    /// write, a bypass of the sole actuation gate) beyond its intended
    /// mandate.
    ElevationOfPrivilege,
}

impl StrideCategory {
    /// The short, machine-stable slug used in finding output.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Spoofing => "spoofing",
            Self::Tampering => "tampering",
            Self::Repudiation => "repudiation",
            Self::InformationDisclosure => "information-disclosure",
            Self::DenialOfService => "denial-of-service",
            Self::ElevationOfPrivilege => "elevation-of-privilege",
        }
    }

    /// Every STRIDE category this pass checks, in a stable order.
    #[must_use]
    pub fn all() -> [Self; 6] {
        [
            Self::Spoofing,
            Self::Tampering,
            Self::Repudiation,
            Self::InformationDisclosure,
            Self::DenialOfService,
            Self::ElevationOfPrivilege,
        ]
    }
}

impl fmt::Display for StrideCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// One of the five surfaces `GATE-LL-9` names, plus [`Self::TreeWide`] for
/// [`run_secrets_scan`]'s findings (which are not scoped to a single named
/// surface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// Glass modules (`ll-glass::modules`) -- the read-only render layer.
    Glass,
    /// The integrations installer (`ll-agent::authority::installer`).
    Installer,
    /// The daemon socket (`ll-daemon::socket` + `ll-daemon::runtime`).
    Socket,
    /// Bridges (`ll-comms::bridges`) -- federation with the eight
    /// external services.
    Bridges,
    /// Dispatch (`ll-comms::dispatch`) -- the `SendPermit`-gated delivery
    /// pipeline.
    Dispatch,
    /// Not one of the five `GATE-LL-9` surfaces; used only for
    /// [`run_secrets_scan`]'s tree-wide findings.
    TreeWide,
}

impl Surface {
    /// The short, machine-stable slug used in finding output.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Glass => "glass",
            Self::Installer => "installer",
            Self::Socket => "socket",
            Self::Bridges => "bridges",
            Self::Dispatch => "dispatch",
            Self::TreeWide => "tree-wide",
        }
    }

    /// The five `GATE-LL-9` surfaces this pass checks, in a stable order
    /// ([`Self::TreeWide`] is deliberately excluded -- it is not one of
    /// them).
    #[must_use]
    pub fn all() -> [Self; 5] {
        [Self::Glass, Self::Installer, Self::Socket, Self::Bridges, Self::Dispatch]
    }

    /// The path(s), relative to the workspace root, this surface's checks
    /// load. A directory is walked recursively; a file is loaded directly.
    fn roots(self) -> &'static [&'static str] {
        match self {
            Self::Glass => &["crates/ll-glass/src/modules"],
            Self::Installer => &["crates/ll-agent/src/authority/installer.rs"],
            Self::Socket => &["crates/ll-daemon/src/socket.rs", "crates/ll-daemon/src/runtime.rs"],
            Self::Bridges => &["crates/ll-comms/src/bridges"],
            Self::Dispatch => &["crates/ll-comms/src/dispatch"],
            Self::TreeWide => &[],
        }
    }
}

impl fmt::Display for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// A finding's severity. Per `GATE-LL-9`'s BLOCK rule, `Critical`/`High`
/// findings must number zero before the gate can seal; `Medium`/`Low`
/// findings are tracked in `docs/risk-register.md` instead of blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Tracked in the risk register; does not block the gate.
    Low,
    /// Tracked in the risk register; does not block the gate.
    Medium,
    /// Blocks the gate (`GATE-LL-9`'s BLOCK rule).
    High,
    /// Blocks the gate (`GATE-LL-9`'s BLOCK rule).
    Critical,
}

impl Severity {
    /// The short, machine-stable slug used in finding output.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// One STRIDE (or secrets-scan) finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrideFinding {
    /// This finding's stable check identifier (e.g.
    /// `"dispatch-no-bare-send-permit-construction"`).
    pub check_id: &'static str,
    /// Which surface this finding concerns.
    pub surface: Surface,
    /// Which STRIDE category this finding concerns.
    pub category: StrideCategory,
    /// How severe this finding is.
    pub severity: Severity,
    /// A human-readable explanation of the risk this check closes.
    pub message: String,
    /// The file this finding was found in (or the surface's canonical
    /// path, for a structural "required marker absent" finding not tied
    /// to one matched line).
    pub file: PathBuf,
    /// 1-indexed line number of the match, or `0` for a structural finding
    /// not tied to a single line.
    pub line: usize,
    /// The (trimmed) offending line text, or a short explanation, for
    /// operator context.
    pub excerpt: String,
}

/// Static metadata describing one check, bundled so the per-check helper
/// calls below never need an unwieldy parameter list.
#[derive(Debug, Clone, Copy)]
struct CheckMeta {
    id: &'static str,
    surface: Surface,
    category: StrideCategory,
    severity: Severity,
    message: &'static str,
}

impl StrideFinding {
    fn from_meta(meta: CheckMeta, file: PathBuf, line: usize, excerpt: impl Into<String>) -> Self {
        Self {
            check_id: meta.id,
            surface: meta.surface,
            category: meta.category,
            severity: meta.severity,
            message: meta.message.to_string(),
            file,
            line,
            excerpt: excerpt.into(),
        }
    }
}

/// The aggregate result of [`run_stride_pass`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StrideReport {
    /// Every finding, in file-then-line order.
    pub findings: Vec<StrideFinding>,
    /// The number of (surface, category) checks this pass ran -- always
    /// `Surface::all().len() * StrideCategory::all().len()` (30) once
    /// [`run_stride_pass`] has returned successfully, since every check
    /// runs unconditionally regardless of whether its surface's files
    /// exist.
    pub checks_run: usize,
    /// The named (non-`TreeWide`) surfaces that actually contributed at
    /// least one scanned `.rs` file. A surface whose declared root(s) are
    /// all absent (renamed/moved/never-built) is simply NOT in this list.
    /// This is the honest accounting behind [`Self::missing_named_surfaces`]
    /// (LLBUG-009): the check matrix runs unconditionally and reports
    /// `checks_run=30` even for an absent surface, so without this a
    /// vanished surface's six checks would silently produce nothing and the
    /// report would read clean — indistinguishable from a real clean scan.
    pub scanned_named_surfaces: Vec<Surface>,
}

impl StrideReport {
    /// True when the pass found zero findings.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// The named (non-`TreeWide`) surfaces whose declared root(s) were ALL
    /// absent, so the surface contributed zero files and its six checks had
    /// nothing to run against (LLBUG-009).
    ///
    /// On a partial fixture tree an absent surface is legitimate ("not built
    /// yet") and is deliberately NOT a finding — `checks_run` stays 30 and
    /// [`Self::is_clean`] may still be true. But on the real, complete tree
    /// every named surface MUST be present; a non-empty result here means a
    /// surface directory was renamed/moved/deleted and its checks silently
    /// vanished. The live `GATE-LL-9` acceptance suite (`tests/stride.rs`)
    /// asserts this stays empty on the real workspace, turning the former
    /// fail-open ("clean because the surface disappeared") into a hard test
    /// failure.
    #[must_use]
    pub fn missing_named_surfaces(&self) -> Vec<Surface> {
        Surface::all()
            .into_iter()
            .filter(|surface| !self.scanned_named_surfaces.contains(surface))
            .collect()
    }

    /// Count of `Critical`/`High` findings -- `GATE-LL-9`'s BLOCK rule
    /// requires this to be zero before the gate can seal.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.findings.iter().filter(|f| f.severity >= Severity::High).count()
    }

    /// Every finding belonging to one (surface, category) cell.
    #[must_use]
    pub fn findings_for(&self, surface: Surface, category: StrideCategory) -> Vec<&StrideFinding> {
        self.findings.iter().filter(|f| f.surface == surface && f.category == category).collect()
    }

    /// Sorts findings by file path, then by line number, for stable,
    /// reproducible output.
    pub fn sort_stable(&mut self) {
        self.findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    }
}

/// One loaded `.rs` file, masked two ways ([`crate::mask::mask_rust`] for
/// code-shape checks, [`crate::mask::mask_comments_only_rust`] for checks
/// that need string content visible) plus its per-line test-context flags
/// ([`crate::context::test_context_lines`]).
#[derive(Debug, Clone)]
struct FileScan {
    path: PathBuf,
    full: String,
    content: String,
    test_lines: Vec<bool>,
}

fn load_rust_file(path: &Path) -> Option<FileScan> {
    let Ok(raw) = fs::read_to_string(path) else {
        return None;
    };
    let full = mask_rust(&raw);
    let content = mask_comments_only_rust(&raw);
    let test_lines = test_context_lines(&full);
    Some(FileScan {
        path: path.to_path_buf(),
        full,
        content,
        test_lines,
    })
}

/// Loads every `.rs` file under `root` (a file or a directory; a
/// nonexistent root yields an empty result, never an error -- this lets a
/// fixture tree populate only the surface(s) relevant to one test).
fn load_rust_files_under(root: &Path) -> io::Result<Vec<FileScan>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for file in collect_files(root)? {
        if classify_file(&file) == FileKind::Rust {
            if let Some(scan) = load_rust_file(&file) {
                out.push(scan);
            }
        }
    }
    Ok(out)
}

fn load_surface(workspace_root: &Path, surface: Surface) -> io::Result<Vec<FileScan>> {
    let mut out = Vec::new();
    for rel in surface.roots() {
        out.extend(load_rust_files_under(&workspace_root.join(rel))?);
    }
    Ok(out)
}

/// Loads every `.rs` file under `root` (recursively), excluding any file
/// whose path contains a `tests` directory component. See this module's
/// own docs ("Design") for why integration-test suites are out of scope
/// for the tree-wide secrets scan.
fn load_rust_files_tree_wide(root: &Path) -> io::Result<Vec<FileScan>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for file in collect_files(root)? {
        if classify_file(&file) != FileKind::Rust {
            continue;
        }
        if file.components().any(|c| c.as_os_str() == "tests") {
            continue;
        }
        if let Some(scan) = load_rust_file(&file) {
            out.push(scan);
        }
    }
    Ok(out)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// Every non-test-context line across `files` (the `content`-masked
/// variant, string content visible, when `visible_strings` is `true`; the
/// `full`-masked code-shape variant otherwise) containing `marker`.
fn find_marker(files: &[FileScan], marker: &str, visible_strings: bool) -> Vec<(PathBuf, usize, String)> {
    let mut hits = Vec::new();
    for f in files {
        let text = if visible_strings { &f.content } else { &f.full };
        for (idx, line) in text.split('\n').enumerate() {
            if f.test_lines.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            if find_chars(&chars, marker).is_some() {
                hits.push((f.path.clone(), idx + 1, line.trim().to_string()));
            }
        }
    }
    hits
}

fn count_marker(files: &[FileScan], marker: &str, visible_strings: bool) -> usize {
    find_marker(files, marker, visible_strings).len()
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Counts occurrences of `marker` (an identifier, e.g. `"INSTALL_ACTION"`)
/// across `files`, requiring both edges of the match to be a non-identifier
/// boundary (start/end of line, or a non-alphanumeric/non-`_` character).
/// This avoids a plain substring scan false-matching an identifier that
/// merely CONTAINS `marker` as a substring -- e.g. `"INSTALL_ACTION"` is a
/// substring of `"UNINSTALL_ACTION"`, so a boundary-blind count would treat
/// a declaration of the latter as an extra reference to the former.
fn count_identifier_marker(files: &[FileScan], marker: &str, visible_strings: bool) -> usize {
    let marker_len = marker.chars().count();
    let mut count = 0usize;
    for f in files {
        let text = if visible_strings { &f.content } else { &f.full };
        for (idx, line) in text.split('\n').enumerate() {
            if f.test_lines.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            let mut from = 0usize;
            while let Some(pos) = find_chars_from(&chars, marker, from) {
                let before_ok = pos == 0 || !is_ident_char(chars[pos - 1]);
                let after_pos = pos + marker_len;
                let after_ok = after_pos >= chars.len() || !is_ident_char(chars[after_pos]);
                if before_ok && after_ok {
                    count += 1;
                }
                from = pos + marker_len.max(1);
            }
        }
    }
    count
}

fn only_named(files: &[FileScan], filename: &str) -> Vec<FileScan> {
    files
        .iter()
        .filter(|f| f.path.file_name().and_then(|n| n.to_str()) == Some(filename))
        .cloned()
        .collect()
}

fn exclude_named(files: &[FileScan], filename: &str) -> Vec<FileScan> {
    files
        .iter()
        .filter(|f| f.path.file_name().and_then(|n| n.to_str()) != Some(filename))
        .cloned()
        .collect()
}

/// The 0-indexed line at which `marker` first appears in `file`'s
/// `full`-masked (code-shape) text, outside test context.
fn first_line_of(file: &FileScan, marker: &str) -> Option<usize> {
    for (idx, line) in file.full.split('\n').enumerate() {
        if file.test_lines.get(idx).copied().unwrap_or(false) {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        if find_chars(&chars, marker).is_some() {
            return Some(idx);
        }
    }
    None
}

/// Finds every file in `files` where `second_marker` appears without being
/// properly gated by `first_marker`. A file is flagged when: (a)
/// `first_marker` is absent entirely; (b) the first `first_marker` appears
/// textually AFTER the first `second_marker`; or (c) the file contains MORE
/// `second_marker` occurrences than `first_marker` occurrences — a strictly
/// ungated seal riding behind an already-gated pair.
///
/// # LLBUG-008: why the count check (c) exists
///
/// Comparing only the FIRST occurrence of each marker (checks a/b) leaves a
/// blind spot: a file whose first acquire correctly precedes its first seal
/// still passes even if a LATER `sink.seal(` has no matching acquire (e.g.
/// `let p = acquire(); sink.seal(a); sink.seal(b);` — one acquire, two
/// seals, so seal `b` is ungated). Requiring at least as many acquisitions
/// as seals closes that per-file hole. The co-location law (ruling 3036: a
/// permit is acquired on the SAME delivery path immediately before its
/// seal) makes a 1:1 acquire:seal ratio the intended shape, so this is a
/// tightening of the real invariant, not an over-restriction — a genuine
/// `for` loop that acquires-then-seals once per iteration is 1:1 textually
/// and still passes.
fn ordering_violations(files: &[FileScan], first_marker: &str, second_marker: &str) -> Vec<(PathBuf, String)> {
    let mut hits = Vec::new();
    for f in files {
        let Some(second_idx) = first_line_of(f, second_marker) else {
            continue;
        };
        match first_line_of(f, first_marker) {
            None => {
                hits.push((
                    f.path.clone(),
                    format!("'{second_marker}' is present but '{first_marker}' never appears before it (or at all)"),
                ));
                continue;
            }
            Some(first_idx) if first_idx > second_idx => {
                hits.push((f.path.clone(), format!("'{first_marker}' appears AFTER '{second_marker}' (wrong order)")));
                continue;
            }
            Some(_) => {}
        }
        let second_count = count_marker(std::slice::from_ref(f), second_marker, false);
        let first_count = count_marker(std::slice::from_ref(f), first_marker, false);
        if second_count > first_count {
            hits.push((
                f.path.clone(),
                format!(
                    "{second_count} '{second_marker}' occurrence(s) but only {first_count} '{first_marker}' -- at least one seal is not individually gated"
                ),
            ));
        }
    }
    hits
}

fn banned(files: &[FileScan], marker: &str, visible_strings: bool, meta: CheckMeta) -> Vec<StrideFinding> {
    find_marker(files, marker, visible_strings)
        .into_iter()
        .map(|(path, line, excerpt)| StrideFinding::from_meta(meta, path, line, excerpt))
        .collect()
}

/// Like [`banned`], but scans several markers for the same check and
/// de-duplicates by `(file, line)` -- two markers of the same banned-shape
/// family (e.g. `"std::process::Command"` and `"Command::new("`) can both
/// match a single fully-qualified call written on one line
/// (`std::process::Command::new(...)`); that is one structural violation on
/// that line, not two, so a second marker matching an already-flagged line
/// is folded into the first finding rather than doubled.
fn banned_any(files: &[FileScan], markers: &[&str], visible_strings: bool, meta: CheckMeta) -> Vec<StrideFinding> {
    let mut seen: Vec<(PathBuf, usize)> = Vec::new();
    let mut out = Vec::new();
    for marker in markers {
        for finding in banned(files, marker, visible_strings, meta) {
            let key = (finding.file.clone(), finding.line);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            out.push(finding);
        }
    }
    out
}

fn require_min(
    files: &[FileScan],
    marker: &str,
    visible_strings: bool,
    min: usize,
    meta: CheckMeta,
    canonical_path: &str,
) -> Vec<StrideFinding> {
    // An absent surface has nothing to scan -- never fabricate a "required
    // marker missing" defect out of a file that was never there to begin
    // with (see this module's docs, "a nonexistent root is treated as
    // having nothing to scan, never an error", extended here to "never a
    // finding" for the same reason).
    if files.is_empty() {
        return Vec::new();
    }
    let count = count_marker(files, marker, visible_strings);
    if count < min {
        vec![StrideFinding::from_meta(
            meta,
            PathBuf::from(canonical_path),
            0,
            format!("found {count} non-test occurrence(s) of '{marker}', need >= {min}"),
        )]
    } else {
        Vec::new()
    }
}

fn require_ordering(files: &[FileScan], first_marker: &str, second_marker: &str, meta: CheckMeta) -> Vec<StrideFinding> {
    ordering_violations(files, first_marker, second_marker)
        .into_iter()
        .map(|(path, detail)| StrideFinding::from_meta(meta, path, 0, detail))
        .collect()
}

// ── Surface: Glass (ll-glass::modules) ──────────────────────────────────

fn glass_checks(files: &[FileScan]) -> Vec<StrideFinding> {
    let mut out = Vec::new();

    out.extend(banned(
        files,
        "\"green\"",
        true,
        CheckMeta {
            id: "glass-no-green-literal",
            surface: Surface::Glass,
            category: StrideCategory::Spoofing,
            severity: Severity::High,
            message: "a literal \"green\" color string bypasses ll-glass's structural no-green render \
                      grammar (ISA-18.2, renderkit::Color) and can fabricate a healthy signal that was \
                      never actually derived through a real render",
        },
    ));

    out.extend(banned_any(
        files,
        &["fs::write(", "File::create("],
        false,
        CheckMeta {
            id: "glass-no-filesystem-writes",
            surface: Surface::Glass,
            category: StrideCategory::Tampering,
            severity: Severity::High,
            message: "ll-glass is IO-free by crate boundary law (it owns no state and performs no IO); a \
                      module performing filesystem writes could tamper with disk state entirely outside \
                      its rendering mandate",
        },
    ));

    out.extend(banned(
        files,
        ".ok();",
        false,
        CheckMeta {
            id: "glass-no-silent-swallow",
            surface: Surface::Glass,
            category: StrideCategory::Repudiation,
            severity: Severity::Medium,
            message: "silently discarding a render outcome (`.ok();`) removes the evidence a later audit \
                      would need to know a render step failed -- the exact repudiation risk this category \
                      flags",
        },
    ));

    out.extend(banned(
        files,
        "env::var(",
        false,
        CheckMeta {
            id: "glass-no-direct-env-read",
            surface: Surface::Glass,
            category: StrideCategory::InformationDisclosure,
            severity: Severity::Medium,
            message: "ll-glass is a pure render boundary; reading an environment variable directly risks \
                      accidentally rendering a secret value straight into a frame",
        },
    ));

    out.extend(banned(
        files,
        "thread::sleep(",
        false,
        CheckMeta {
            id: "glass-no-blocking-sleep",
            surface: Surface::Glass,
            category: StrideCategory::DenialOfService,
            severity: Severity::Medium,
            message: "a pure render function must never block; a sleep call here would starve the whole \
                      render pipeline for every module sharing its caller's thread",
        },
    ));

    out.extend(banned_any(
        files,
        &["std::process::Command", "Command::new("],
        false,
        CheckMeta {
            id: "glass-no-process-invocation",
            surface: Surface::Glass,
            category: StrideCategory::ElevationOfPrivilege,
            severity: Severity::Critical,
            message: "ll-glass's crate boundary is read-only rendering; invoking a process from here would \
                      be an escalation from inert display into process control",
        },
    ));

    out
}

// ── Surface: Installer (ll-agent::authority::installer) ────────────────

const INSTALLER_PATH: &str = "crates/ll-agent/src/authority/installer.rs";

fn installer_checks(files: &[FileScan]) -> Vec<StrideFinding> {
    let mut out = Vec::new();

    out.extend(require_min(
        files,
        "ensure_not_symlink(",
        false,
        2,
        CheckMeta {
            id: "installer-symlink-refusal-wired",
            surface: Surface::Installer,
            category: StrideCategory::Spoofing,
            severity: Severity::High,
            message: "the installer's symlink-refusal check must be both defined and actually invoked \
                      before any write; without it, a symlinked config target is never refused, letting \
                      an attacker's symlink impersonate (spoof) the real config file",
        },
        INSTALLER_PATH,
    ));

    out.extend(banned_any(
        files,
        &["std::process::Command", "Command::new("],
        false,
        CheckMeta {
            id: "installer-no-process-exec",
            surface: Surface::Installer,
            category: StrideCategory::Tampering,
            severity: Severity::Critical,
            message: "the installer must never execute fetched/hook content; a process invocation here \
                      would let installed hook text run immediately rather than only ever being spliced \
                      in as inert JSON string data",
        },
    ));

    out.extend(installer_repudiation(files));

    out.extend(banned_any(
        files,
        &["println!(", "eprintln!(", "dbg!("],
        false,
        CheckMeta {
            id: "installer-no-content-logging",
            surface: Surface::Installer,
            category: StrideCategory::InformationDisclosure,
            severity: Severity::Medium,
            message: "the installer stashes a caller's pre-existing config content byte-for-byte; printing \
                      it anywhere would leak that content (which may itself carry secrets) to \
                      stdout/stderr/logs",
        },
    ));

    out.extend(require_min(
        files,
        "symlink_metadata(",
        false,
        1,
        CheckMeta {
            id: "installer-non-following-existence-checks",
            surface: Surface::Installer,
            category: StrideCategory::DenialOfService,
            severity: Severity::Medium,
            message: "existence/ownership probes must use the non-following symlink_metadata, never plain \
                      metadata; otherwise a symlink loop can drive pathological, unbounded work before any \
                      write is even attempted",
        },
        INSTALLER_PATH,
    ));

    out.extend(require_min(
        files,
        "ensure_within_root(",
        false,
        2,
        CheckMeta {
            id: "installer-root-containment-wired",
            surface: Surface::Installer,
            category: StrideCategory::ElevationOfPrivilege,
            severity: Severity::Critical,
            message: "canonical root-containment must be both defined and enforced before every write; \
                      without it a path-traversal input could escape the caller's intended scope entirely",
        },
        INSTALLER_PATH,
    ));

    out
}

fn installer_repudiation(files: &[FileScan]) -> Vec<StrideFinding> {
    let meta = CheckMeta {
        id: "installer-actions-are-receipted",
        surface: Surface::Installer,
        category: StrideCategory::Repudiation,
        severity: Severity::Medium,
        message: "install/uninstall must each mint an accountable receipt keyed by its own action constant; \
                  a declared-but-never-referenced action constant means the action could happen with \
                  nothing minted to prove it did",
    };
    if files.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if count_identifier_marker(files, "INSTALL_ACTION", false) < 2 {
        out.push(StrideFinding::from_meta(
            meta,
            PathBuf::from(INSTALLER_PATH),
            0,
            "INSTALL_ACTION is declared but not referenced anywhere else outside test context",
        ));
    }
    if count_identifier_marker(files, "UNINSTALL_ACTION", false) < 2 {
        out.push(StrideFinding::from_meta(
            meta,
            PathBuf::from(INSTALLER_PATH),
            0,
            "UNINSTALL_ACTION is declared but not referenced anywhere else outside test context",
        ));
    }
    out
}

// ── Surface: Socket (ll-daemon::socket + ll-daemon::runtime) ────────────

const SOCKET_PATH: &str = "crates/ll-daemon/src/socket.rs";

fn socket_checks(files: &[FileScan]) -> Vec<StrideFinding> {
    let mut out = Vec::new();
    let socket_rs = only_named(files, "socket.rs");
    let runtime_rs = only_named(files, "runtime.rs");

    out.extend(require_min(
        files,
        "set_mode(0o600)",
        false,
        1,
        CheckMeta {
            id: "socket-tightened-to-owner-only",
            surface: Surface::Socket,
            category: StrideCategory::Spoofing,
            severity: Severity::Critical,
            message: "the socket must be tightened to owner-only (0600); without it, any local user could \
                      open a connection and impersonate a legitimate client",
        },
        SOCKET_PATH,
    ));

    out.extend(socket_tampering(&socket_rs));

    out.extend(banned(
        &runtime_rs,
        "eprintln!(",
        false,
        CheckMeta {
            id: "socket-daemon-logs-to-file-not-stderr",
            surface: Surface::Socket,
            category: StrideCategory::Repudiation,
            severity: Severity::Medium,
            message: "daemon lifecycle lines must be logged to a FILE, never inherited/piped stderr; an \
                      eprintln! here can vanish silently on SIGPIPE, destroying the only trail proving a \
                      lifecycle event occurred",
        },
    ));

    out.extend(banned(
        files,
        "\"/tmp",
        true,
        CheckMeta {
            id: "socket-no-tmp-fallback",
            surface: Surface::Socket,
            category: StrideCategory::InformationDisclosure,
            severity: Severity::High,
            message: "the socket must never fall back to a shared, world-traversable /tmp location; \
                      XDG_RUNTIME_DIR is the only permitted resolution, and a hardcoded /tmp path could \
                      expose the socket's presence/metadata to every local user",
        },
    ));

    out.extend(require_ordering(
        &socket_rs,
        "ensure_secure_parent_dir(",
        "UnixListener::bind(",
        CheckMeta {
            id: "socket-parent-dir-secured-before-bind",
            surface: Surface::Socket,
            category: StrideCategory::DenialOfService,
            severity: Severity::Medium,
            message: "the parent directory must be locked to owner-only BEFORE bind(2) runs; binding first \
                      leaves a window where another local process can race to occupy the runtime directory \
                      and deny the daemon its own socket path",
        },
    ));

    out.extend(require_ordering(
        &socket_rs,
        "UnixListener::bind(",
        "set_mode(0o600)",
        CheckMeta {
            id: "socket-permissions-tightened-after-bind",
            surface: Surface::Socket,
            category: StrideCategory::ElevationOfPrivilege,
            severity: Severity::Critical,
            message: "permissions must be tightened to 0600 AFTER the bind syscall, never relying on umask \
                      alone; reversing the order (or omitting the post-bind chmod) can leave the socket \
                      group/other-accessible during the window between creation and permission-tightening",
        },
    ));

    out
}

fn socket_tampering(socket_rs: &[FileScan]) -> Vec<StrideFinding> {
    let meta = CheckMeta {
        id: "socket-stale-cleanup-verifies-socket-type",
        surface: Surface::Socket,
        category: StrideCategory::Tampering,
        severity: Severity::High,
        message: "stale-socket cleanup must verify the path is actually a socket (via non-following \
                  symlink_metadata + a socket-type check) before ever unlinking it; without this, cleanup \
                  could be tricked into removing/tampering with an unrelated file placed at the socket path",
    };
    if socket_rs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if count_marker(socket_rs, "symlink_metadata(", false) < 1 {
        out.push(StrideFinding::from_meta(
            meta,
            PathBuf::from(SOCKET_PATH),
            0,
            "no non-following symlink_metadata check found before stale-socket cleanup",
        ));
    }
    if count_marker(socket_rs, "is_socket()", false) < 1 {
        out.push(StrideFinding::from_meta(
            meta,
            PathBuf::from(SOCKET_PATH),
            0,
            "no is_socket() type verification found before stale-socket cleanup",
        ));
    }
    out
}

// ── Surface: Bridges (ll-comms::bridges) ────────────────────────────────

const BRIDGES_PATH: &str = "crates/ll-comms/src/bridges";

fn bridges_checks(files: &[FileScan]) -> Vec<StrideFinding> {
    let mut out = Vec::new();
    let pv2_registration = only_named(files, "pv2_registration.rs");

    out.extend(banned_any(
        files,
        &["bridge: &str", "bridge: String", "bridge_id: &str", "bridge_id: String"],
        false,
        CheckMeta {
            id: "bridges-no-stringly-bridge-identity",
            surface: Surface::Bridges,
            category: StrideCategory::Spoofing,
            severity: Severity::High,
            message: "a bridge identity accepted as a bare string at a function boundary bypasses \
                      BridgeId's closed, exhaustive enum -- any caller-supplied string could then claim to \
                      be (spoof) a federated bridge that either doesn't exist or collides with a real one",
        },
    ));

    out.extend(banned_any(
        files,
        &["RecordedProbe::new(", "RecordedProbe::default("],
        false,
        CheckMeta {
            id: "bridges-no-fixture-in-production-path",
            surface: Surface::Bridges,
            category: StrideCategory::Tampering,
            severity: Severity::High,
            message: "RecordedProbe is a hermetic test fixture; constructing it from a non-test code path \
                      would let scripted/fabricated probe outcomes substitute for a real live probe result \
                      in production",
        },
    ));

    out.extend(require_min(
        files,
        ".record_outcome(",
        false,
        1,
        CheckMeta {
            id: "bridges-outcomes-folded-into-breaker",
            surface: Surface::Bridges,
            category: StrideCategory::Repudiation,
            severity: Severity::Medium,
            message: "every registration/probe outcome must be folded into the client's breaker state via \
                      record_outcome; an outcome that never reaches it leaves no auditable trace that the \
                      attempt (or its result) ever happened",
        },
        BRIDGES_PATH,
    ));

    out.extend(banned_any(
        files,
        &["token=", "api_key=", "secret="],
        true,
        CheckMeta {
            id: "bridges-no-inline-secret-in-url",
            surface: Surface::Bridges,
            category: StrideCategory::InformationDisclosure,
            severity: Severity::High,
            message: "embedding a secret directly in a bridge URL's query string risks that secret being \
                      persisted verbatim in logs, probe-outcome evidence, or receipts",
        },
    ));

    out.extend(banned(
        files,
        "TcpStream::connect(",
        false,
        CheckMeta {
            id: "bridges-no-unbounded-tcp-connect",
            surface: Surface::Bridges,
            category: StrideCategory::DenialOfService,
            severity: Severity::Medium,
            message: "every bridge TCP connection must use the bounded TcpStream::connect_timeout, never \
                      the unbounded connect, or a hung/unresponsive bridge can block the probing thread \
                      indefinitely",
        },
    ));

    out.extend(banned_any(
        &pv2_registration,
        &["TcpStream", "std::net::"],
        false,
        CheckMeta {
            id: "bridges-registration-opens-no-socket",
            surface: Surface::Bridges,
            category: StrideCategory::ElevationOfPrivilege,
            severity: Severity::Critical,
            message: "pv2_registration.rs composes typed request/response shapes only; it must never open \
                      its own socket, or this crate would self-escalate an external_write actuation that \
                      this habitat's law requires to run only behind the daemon's live lane + consent \
                      admission",
        },
    ));

    out
}

// ── Surface: Dispatch (ll-comms::dispatch) ──────────────────────────────

const DISPATCH_PATH: &str = "crates/ll-comms/src/dispatch";

fn dispatch_checks(files: &[FileScan]) -> Vec<StrideFinding> {
    let mut out = Vec::new();
    let without_permit_rs = exclude_named(files, "permit.rs");
    let error_rs = only_named(files, "error.rs");

    out.extend(banned(
        &without_permit_rs,
        "SendPermit(",
        false,
        CheckMeta {
            id: "dispatch-no-bare-send-permit-construction",
            surface: Surface::Dispatch,
            category: StrideCategory::Spoofing,
            severity: Severity::Critical,
            message: "SendPermit must only ever be constructed by SendPermit::acquire; a direct \
                      tuple-construction anywhere else would fabricate a permit token without ever having \
                      satisfied the real actuation_send_permitted check -- a forged authorization is \
                      exactly the identity/authority spoof this category flags",
        },
    ));

    out.extend(banned_any(
        files,
        &["struct ReceiptChain", "enum ReceiptChain"],
        false,
        CheckMeta {
            id: "dispatch-no-second-receipt-chain-type",
            surface: Surface::Dispatch,
            category: StrideCategory::Tampering,
            severity: Severity::Critical,
            message: "the only legitimate ReceiptChain is ll_core's hash-chain writer; a second, \
                      locally-defined type of the same shape could silently substitute a non-verifying, \
                      tamperable receipt writer for the audited one",
        },
    ));

    out.extend(require_min(
        files,
        "ReadbackSealReceipt",
        false,
        2,
        CheckMeta {
            id: "dispatch-deliveries-are-sealed",
            surface: Surface::Dispatch,
            category: StrideCategory::Repudiation,
            severity: Severity::Medium,
            message: "every delivered dispatch must be sealed through a ReadbackSealReceipt; if the type \
                      is never actually referenced along the delivery path, a delivery could be reported \
                      without ever being provably sealed",
        },
        DISPATCH_PATH,
    ));

    out.extend(banned(
        &error_rs,
        "payload",
        false,
        CheckMeta {
            id: "dispatch-errors-never-carry-raw-payload",
            surface: Surface::Dispatch,
            category: StrideCategory::InformationDisclosure,
            severity: Severity::Medium,
            message: "DispatchError must never carry the raw dispatched payload text; doing so would echo \
                      potentially sensitive command content into every log/receipt an error passes through",
        },
    ));

    out.extend(require_min(
        files,
        "PACING_MS",
        false,
        2,
        CheckMeta {
            id: "dispatch-pacing-constant-is-consulted",
            surface: Surface::Dispatch,
            category: StrideCategory::DenialOfService,
            severity: Severity::Medium,
            message: "the pacing floor (PACING_MS) must actually be consulted by the scheduler, not merely \
                      declared; an unconsulted pacing constant is dead code that would let a caller flood a \
                      pane at unbounded rate",
        },
        DISPATCH_PATH,
    ));

    // LLBUG-008: scan EVERY dispatch-surface file (except permit.rs, which
    // only DEFINES `SendPermit` and exercises it in its own tests), not just
    // queue.rs. The permit-before-seal invariant must hold on whatever file a
    // `sink.seal(` lives on; scoping the check to queue.rs let an ungated
    // seal added to any sibling dispatch file pass GATE-LL-9 clean. Files
    // with no `sink.seal(` are skipped by `ordering_violations` itself, so
    // widening the scope cannot manufacture a false finding.
    out.extend(require_ordering(
        &without_permit_rs,
        "SendPermit::acquire(",
        "sink.seal(",
        CheckMeta {
            id: "dispatch-permit-acquired-before-sink-seal",
            surface: Surface::Dispatch,
            category: StrideCategory::ElevationOfPrivilege,
            severity: Severity::Critical,
            message: "a delivery must never reach the sink before a permit has been acquired for it; \
                      reversing the order (or calling the sink without ever acquiring a permit) would let a \
                      paced dispatch escalate straight to actuation without passing the sole actuation gate",
        },
    ));

    out
}

/// Runs the full `GATE-LL-9` STRIDE pass (T8.1): 30 deterministic checks --
/// the five named surfaces (glass, integrations installer, daemon socket,
/// bridges, dispatch) crossed with the six STRIDE categories -- over
/// `workspace_root` (the `loom-lattice-habitat` repo root, or a fixture
/// tree mirroring its relative layout).
///
/// # Errors
///
/// Returns an [`io::Error`] (`ErrorKind::NotFound`/`NotADirectory`) if
/// `workspace_root` itself does not exist or is not a directory -- an
/// invalid ROOT can never silently produce a `is_clean()` report, which
/// would be indistinguishable from a genuinely clean scan of a real tree
/// (Finding 4, remediation r1: a caller that passes a missing/mistyped
/// root by mistake must be told so, never handed a fabricated "0 findings,
/// `checks_run=30`" success). Also returns an [`io::Error`] if one of the
/// five surfaces' own root path exists but cannot be listed. A surface
/// root that does not exist, INSIDE an otherwise-valid `workspace_root`, is
/// still treated as having nothing to scan, never an error -- that is a
/// legitimate "this surface isn't built yet" state, not an operator
/// mistake (see [`load_rust_files_under`]'s own docs).
pub fn run_stride_pass(workspace_root: &Path) -> io::Result<StrideReport> {
    if !workspace_root.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("run_stride_pass: workspace root does not exist: {}", workspace_root.display()),
        ));
    }
    if !workspace_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("run_stride_pass: workspace root is not a directory: {}", workspace_root.display()),
        ));
    }
    let glass = load_surface(workspace_root, Surface::Glass)?;
    let installer = load_surface(workspace_root, Surface::Installer)?;
    let socket = load_surface(workspace_root, Surface::Socket)?;
    let bridges = load_surface(workspace_root, Surface::Bridges)?;
    let dispatch = load_surface(workspace_root, Surface::Dispatch)?;

    // LLBUG-009: record which named surfaces actually contributed files, so a
    // renamed/moved surface (which loads zero files and silently drops its
    // six checks) is caller-detectable via `missing_named_surfaces()` rather
    // than masquerading as a clean scan.
    let scanned_named_surfaces = [
        (Surface::Glass, &glass),
        (Surface::Installer, &installer),
        (Surface::Socket, &socket),
        (Surface::Bridges, &bridges),
        (Surface::Dispatch, &dispatch),
    ]
    .into_iter()
    .filter_map(|(surface, files)| (!files.is_empty()).then_some(surface))
    .collect();

    let mut findings = Vec::new();
    findings.extend(glass_checks(&glass));
    findings.extend(installer_checks(&installer));
    findings.extend(socket_checks(&socket));
    findings.extend(bridges_checks(&bridges));
    findings.extend(dispatch_checks(&dispatch));

    let mut report = StrideReport {
        findings,
        checks_run: Surface::all().len() * StrideCategory::all().len(),
        scanned_named_surfaces,
    };
    report.sort_stable();
    Ok(report)
}

// ── Secrets scan (tree-wide, T8.1 item 2) ───────────────────────────────

/// Known secret-material literal markers: provider API-key prefixes and
/// the PEM private-key header. Deliberately a small, high-precision list
/// (false negatives over a generic entropy heuristic's false positives).
///
/// Every marker below is built at runtime by concatenating two literal
/// halves -- the same self-reference precedent
/// [`crate::patterns::focus_next_pane`] already establishes for this exact
/// crate (see that module's doc for the rationale): it keeps this file's
/// own raw source from containing the contiguous secret-shaped substring,
/// so [`run_secrets_scan`] run over this crate's own tree never flags this
/// module's own detection vocabulary as a leaked credential.
fn secret_literal_prefixes() -> Vec<String> {
    vec![
        format!("{}{}", "sk-ant", "-"),
        format!("{}{}", "sk-proj", "-"),
        format!("{}{}", "AKI", "A"),
        format!("{}{}", "ghp", "_"),
        format!("{}{}", "xoxb", "-"),
        format!("{}{}", "-----BEG", "IN "),
    ]
}

fn secrets_derived_debug_leak(files: &[FileScan]) -> Vec<StrideFinding> {
    let meta = CheckMeta {
        id: "secrets-no-derived-debug-on-secret-type",
        surface: Surface::TreeWide,
        category: StrideCategory::InformationDisclosure,
        severity: Severity::Critical,
        message: "a #[derive(Debug)] attached to a struct/enum whose name contains \"Secret\" prints that \
                  type's raw field contents verbatim; the SecretHandle/SecretValue convention is a \
                  HAND-WRITTEN Debug impl that redacts the value -- a derived Debug on a Secret-named type \
                  reopens exactly the leak that convention exists to close",
    };
    let mut out = Vec::new();
    for f in files {
        let lines: Vec<&str> = f.full.split('\n').collect();
        for (idx, line) in lines.iter().enumerate() {
            if f.test_lines.get(idx).copied().unwrap_or(false) {
                continue;
            }
            if !(line.contains("#[derive(") && line.contains("Debug")) {
                continue;
            }
            // LLBUG-007/024 (single-line blind spot): the forward scan below
            // starts at idx+1 and so never inspects the derive line ITSELF.
            // A one-line `#[derive(Debug)] struct FooSecret(String);` (the
            // attribute and the type declaration on the SAME physical line)
            // therefore slipped past entirely. Check the derive line for an
            // inline type declaration first, mirroring the multi-line arm's
            // own name/decl test, before falling through to the forward scan
            // for the conventional attribute-then-decl-on-next-line shape.
            let inline_decl = line.contains("struct ") || line.contains("enum ");
            if inline_decl && contains_ignore_ascii_case(line, "secret") {
                out.push(StrideFinding::from_meta(meta, f.path.clone(), idx + 1, line.trim().to_string()));
                continue;
            }
            let mut j = idx + 1;
            while j < lines.len() {
                let candidate = lines[j].trim_start();
                let is_skippable = candidate.is_empty() || candidate.starts_with("#[") || candidate.starts_with("//");
                if is_skippable {
                    j += 1;
                    continue;
                }
                break;
            }
            let Some(decl) = lines.get(j) else { continue };
            let is_type_decl = decl.contains("struct ") || decl.contains("enum ");
            if is_type_decl && contains_ignore_ascii_case(decl, "secret") {
                out.push(StrideFinding::from_meta(meta, f.path.clone(), j + 1, decl.trim().to_string()));
            }
        }
    }
    out
}

fn secrets_evidence_inline_resolve(files: &[FileScan]) -> Vec<StrideFinding> {
    let meta = CheckMeta {
        id: "secrets-no-resolved-secret-inlined-into-evidence",
        surface: Surface::TreeWide,
        category: StrideCategory::InformationDisclosure,
        severity: Severity::Critical,
        message: "a resolved secret value (`.resolve(`) must never be inlined directly into a receipted \
                  `Evidence::new(` call on the same line -- receipts are persisted and chain-verified, so \
                  any secret baked into one is permanently, irreversibly disclosed",
    };
    let mut out = Vec::new();
    for f in files {
        for (idx, line) in f.full.split('\n').enumerate() {
            if f.test_lines.get(idx).copied().unwrap_or(false) {
                continue;
            }
            if line.contains("Evidence::new(") && line.contains(".resolve(") {
                out.push(StrideFinding::from_meta(meta, f.path.clone(), idx + 1, line.trim().to_string()));
            }
        }
    }
    out
}

fn secrets_raw_literal_scan(files: &[FileScan]) -> Vec<StrideFinding> {
    let meta = CheckMeta {
        id: "secrets-no-raw-key-literal",
        surface: Surface::TreeWide,
        category: StrideCategory::InformationDisclosure,
        severity: Severity::Critical,
        message: "a hardcoded string matches a known secret-material prefix/marker (a provider API key or \
                  a PEM private-key header); credentials must never be committed as source literals -- use \
                  an environment-variable-name-only SecretHandle instead",
    };
    let mut out = Vec::new();
    for f in files {
        for (idx, line) in f.content.split('\n').enumerate() {
            if f.test_lines.get(idx).copied().unwrap_or(false) {
                continue;
            }
            for prefix in secret_literal_prefixes() {
                if line.contains(&prefix) {
                    out.push(StrideFinding::from_meta(meta, f.path.clone(), idx + 1, line.trim().to_string()));
                    break;
                }
            }
        }
    }
    out
}

/// Runs the tree-wide secrets scan (the P7 `SecretHandle` non-containment
/// convention check) over every `.rs` file under `workspace_root`, outside
/// any `tests/` directory (see this module's docs, "Design").
///
/// # Errors
///
/// Returns an [`io::Error`] (`ErrorKind::NotFound`/`NotADirectory`) if
/// `workspace_root` itself does not exist or is not a directory -- an
/// invalid ROOT can never silently produce an empty-findings "clean" scan,
/// which would be indistinguishable from a genuinely clean tree-wide scan
/// of a real tree (Finding 3, remediation r2: this is the exact same class
/// [`run_stride_pass`] already guards against for its own `workspace_root`
/// parameter — a mistyped/missing root handed to *this* entry point must be
/// told so too, never handed a fabricated "0 findings" success). Also
/// returns an [`io::Error`] if `workspace_root` itself exists but cannot be
/// listed.
pub fn run_secrets_scan(workspace_root: &Path) -> io::Result<Vec<StrideFinding>> {
    if !workspace_root.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("run_secrets_scan: workspace root does not exist: {}", workspace_root.display()),
        ));
    }
    if !workspace_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("run_secrets_scan: workspace root is not a directory: {}", workspace_root.display()),
        ));
    }
    let files = load_rust_files_tree_wide(workspace_root)?;
    let mut out = Vec::new();
    out.extend(secrets_derived_debug_leak(&files));
    out.extend(secrets_evidence_inline_resolve(&files));
    out.extend(secrets_raw_literal_scan(&files));
    out.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        run_secrets_scan, run_stride_pass, Severity, StrideCategory, Surface,
    };
    use std::fs;
    use std::io;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    fn scratch_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("ll-gate-stride-tests").join(name);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create scratch dir");
        base
    }

    fn write_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        let mut f = fs::File::create(path).expect("create file");
        f.write_all(contents.as_bytes()).expect("write file");
    }

    // ---- StrideCategory / Surface / Severity ---------------------------------

    #[test]
    fn stride_category_slugs_are_stable() {
        assert_eq!(StrideCategory::Spoofing.slug(), "spoofing");
        assert_eq!(StrideCategory::Tampering.slug(), "tampering");
        assert_eq!(StrideCategory::Repudiation.slug(), "repudiation");
        assert_eq!(StrideCategory::InformationDisclosure.slug(), "information-disclosure");
        assert_eq!(StrideCategory::DenialOfService.slug(), "denial-of-service");
        assert_eq!(StrideCategory::ElevationOfPrivilege.slug(), "elevation-of-privilege");
    }

    #[test]
    fn stride_category_all_has_six_distinct_entries() {
        let all = StrideCategory::all();
        assert_eq!(all.len(), 6);
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b);
                }
            }
        }
    }

    #[test]
    fn stride_category_display_matches_slug() {
        assert_eq!(format!("{}", StrideCategory::Tampering), "tampering");
    }

    #[test]
    fn surface_slugs_are_stable() {
        assert_eq!(Surface::Glass.slug(), "glass");
        assert_eq!(Surface::Installer.slug(), "installer");
        assert_eq!(Surface::Socket.slug(), "socket");
        assert_eq!(Surface::Bridges.slug(), "bridges");
        assert_eq!(Surface::Dispatch.slug(), "dispatch");
        assert_eq!(Surface::TreeWide.slug(), "tree-wide");
    }

    #[test]
    fn surface_all_has_exactly_the_five_gate_ll_9_surfaces() {
        let all = Surface::all();
        assert_eq!(all.len(), 5);
        assert!(!all.contains(&Surface::TreeWide));
    }

    #[test]
    fn surface_display_matches_slug() {
        assert_eq!(format!("{}", Surface::Dispatch), "dispatch");
    }

    #[test]
    fn severity_orders_low_below_critical() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn severity_slugs_are_stable() {
        assert_eq!(Severity::Low.slug(), "low");
        assert_eq!(Severity::Critical.slug(), "critical");
    }

    #[test]
    fn severity_display_matches_slug() {
        assert_eq!(format!("{}", Severity::High), "high");
    }

    // ---- StrideReport ---------------------------------------------------------

    #[test]
    fn empty_report_is_clean_and_has_zero_block_count() {
        let report = super::StrideReport::default();
        assert!(report.is_clean());
        assert_eq!(report.block_count(), 0);
    }

    #[test]
    fn block_count_counts_only_high_and_critical() {
        let mut report = super::StrideReport::default();
        let meta = |severity: Severity| super::CheckMeta {
            id: "t",
            surface: Surface::Glass,
            category: StrideCategory::Spoofing,
            severity,
            message: "m",
        };
        report.findings.push(super::StrideFinding::from_meta(meta(Severity::Low), PathBuf::from("a"), 1, "x"));
        report.findings.push(super::StrideFinding::from_meta(meta(Severity::Medium), PathBuf::from("a"), 2, "x"));
        report.findings.push(super::StrideFinding::from_meta(meta(Severity::High), PathBuf::from("a"), 3, "x"));
        report.findings.push(super::StrideFinding::from_meta(meta(Severity::Critical), PathBuf::from("a"), 4, "x"));
        assert!(!report.is_clean());
        assert_eq!(report.block_count(), 2);
    }

    #[test]
    fn findings_for_filters_by_surface_and_category() {
        let mut report = super::StrideReport::default();
        let meta = |surface: Surface, category: StrideCategory| super::CheckMeta {
            id: "t",
            surface,
            category,
            severity: Severity::Low,
            message: "m",
        };
        report.findings.push(super::StrideFinding::from_meta(
            meta(Surface::Glass, StrideCategory::Spoofing),
            PathBuf::from("a"),
            1,
            "x",
        ));
        report.findings.push(super::StrideFinding::from_meta(
            meta(Surface::Dispatch, StrideCategory::Tampering),
            PathBuf::from("b"),
            2,
            "y",
        ));
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::Spoofing).len(), 1);
        assert_eq!(report.findings_for(Surface::Dispatch, StrideCategory::Tampering).len(), 1);
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::Spoofing).len(), 0);
    }

    #[test]
    fn sort_stable_orders_by_file_then_line() {
        let mut report = super::StrideReport::default();
        let meta = super::CheckMeta {
            id: "t",
            surface: Surface::Glass,
            category: StrideCategory::Spoofing,
            severity: Severity::Low,
            message: "m",
        };
        report.findings.push(super::StrideFinding::from_meta(meta, PathBuf::from("b.rs"), 5, "x"));
        report.findings.push(super::StrideFinding::from_meta(meta, PathBuf::from("a.rs"), 9, "x"));
        report.findings.push(super::StrideFinding::from_meta(meta, PathBuf::from("a.rs"), 2, "x"));
        report.sort_stable();
        let ordered: Vec<(String, usize)> = report.findings.iter().map(|f| (f.file.display().to_string(), f.line)).collect();
        assert_eq!(
            ordered,
            vec![("a.rs".to_string(), 2), ("a.rs".to_string(), 9), ("b.rs".to_string(), 5)]
        );
    }

    // ---- run_stride_pass: absent surfaces --------------------------------------

    #[test]
    fn nonexistent_workspace_root_is_a_typed_error_never_a_clean_report() {
        // Finding 4 (remediation r1): an absent/invalid ROOT must never be
        // indistinguishable from a genuinely clean scan of a real tree. A
        // SURFACE that is absent INSIDE a valid root still reports clean
        // (see the tests just below, which all use a real `scratch_dir`) --
        // this test is specifically about the ROOT argument itself.
        let dir = scratch_dir("nonexistent_root");
        let missing = dir.join("does-not-exist");
        let err = run_stride_pass(&missing).expect_err("a missing workspace root must be a typed error, never a clean report");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn workspace_root_that_is_a_plain_file_is_a_typed_error() {
        let dir = scratch_dir("root_is_a_file");
        let file_root = dir.join("not-a-directory");
        write_file(&file_root, "not a directory\n");
        let err = run_stride_pass(&file_root).expect_err("a non-directory workspace root must be a typed error");
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
    }

    #[test]
    fn checks_run_is_always_thirty() {
        // A valid root with every surface absent (the nonexistent-SURFACE
        // case [`load_surface`]'s own docs describe, distinct from the
        // nonexistent-ROOT case above) still reports a clean, fully-run
        // (30 checks) report -- a valid but otherwise-empty root is a
        // legitimate "nothing built yet" state, never an operator mistake.
        let dir = scratch_dir("checks_run_thirty");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.is_clean());
        assert_eq!(report.checks_run, 30);
    }

    #[test]
    fn all_surfaces_absent_reports_every_named_surface_missing() {
        // LLBUG-009: an empty tree is still "clean" by design (nothing built
        // yet), but the report must now HONESTLY account that no named
        // surface was scanned -- the signal a caller uses to tell a genuine
        // clean scan from a vanished-surface fail-open.
        let dir = scratch_dir("all_surfaces_absent");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.is_clean());
        assert_eq!(report.missing_named_surfaces().len(), Surface::all().len());
    }

    #[test]
    fn a_renamed_surface_directory_is_reported_missing_not_silently_clean() {
        // LLBUG-009: populate four surfaces and leave the dispatch surface's
        // directory absent (exactly what a rename/move does). The scan stays
        // "clean" (no findings) by design, but the vanished surface is now
        // DETECTABLE via missing_named_surfaces(), closing the fail-open where
        // six checks silently drop while checks_run still reports 30.
        let dir = scratch_dir("renamed_surface_detected");
        write_file(&dir.join("crates/ll-glass/src/modules/x.rs"), "pub fn r() -> u32 {\n    1\n}\n");
        write_file(&dir.join("crates/ll-agent/src/authority/installer.rs"), "pub fn i() -> u32 {\n    1\n}\n");
        write_file(&dir.join("crates/ll-daemon/src/socket.rs"), "pub fn s() -> u32 {\n    1\n}\n");
        write_file(&dir.join("crates/ll-comms/src/bridges/b.rs"), "pub fn b() -> u32 {\n    1\n}\n");
        // crates/ll-comms/src/dispatch deliberately absent (the "renamed" surface).
        let report = run_stride_pass(&dir).expect("scan");
        let missing = report.missing_named_surfaces();
        assert_eq!(missing, vec![Surface::Dispatch], "only the absent dispatch surface must be reported missing: {missing:?}");
    }

    // ---- Glass: seeded-violation RED tests -------------------------------------

    #[test]
    fn glass_green_literal_is_flagged() {
        let dir = scratch_dir("glass_green_literal");
        write_file(
            &dir.join("crates/ll-glass/src/modules/warden/x.rs"),
            "pub fn render() -> String {\n    \"green\".to_string()\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::Spoofing).len(), 1);
    }

    #[test]
    fn glass_clean_tree_has_no_spoofing_finding() {
        let dir = scratch_dir("glass_clean_no_green");
        write_file(&dir.join("crates/ll-glass/src/modules/warden/x.rs"), "pub fn render() -> u8 { 1 }\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Glass, StrideCategory::Spoofing).is_empty());
    }

    #[test]
    fn glass_filesystem_write_is_flagged() {
        let dir = scratch_dir("glass_fs_write");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render() {\n    let _ = std::fs::write(\"x\", \"y\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::Tampering).len(), 1);
    }

    #[test]
    fn glass_silent_swallow_is_flagged() {
        let dir = scratch_dir("glass_silent_swallow");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render(r: Result<(), String>) {\n    r.ok();\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::Repudiation).len(), 1);
    }

    #[test]
    fn glass_direct_env_read_is_flagged() {
        let dir = scratch_dir("glass_env_read");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render() -> Option<String> {\n    std::env::var(\"SECRET\").ok()\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::InformationDisclosure).len(), 1);
    }

    #[test]
    fn glass_blocking_sleep_is_flagged() {
        let dir = scratch_dir("glass_sleep");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render() {\n    std::thread::sleep(std::time::Duration::from_secs(1));\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Glass, StrideCategory::DenialOfService).len(), 1);
    }

    #[test]
    fn glass_process_invocation_is_flagged_and_is_critical() {
        let dir = scratch_dir("glass_process_command");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render() {\n    let _ = std::process::Command::new(\"ls\").status();\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Glass, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn glass_seeded_violation_inside_cfg_test_is_exempt() {
        let dir = scratch_dir("glass_cfg_test_exempt");
        write_file(
            &dir.join("crates/ll-glass/src/modules/dev/x.rs"),
            "pub fn render() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fixture() {\n        let s = \"green\";\n        assert_eq!(s, \"green\");\n    }\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Glass, StrideCategory::Spoofing).is_empty());
    }

    // ---- Installer: seeded-violation + presence tests --------------------------

    #[test]
    fn installer_missing_symlink_refusal_is_flagged() {
        let dir = scratch_dir("installer_no_symlink_refusal");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub fn install() -> Result<(), String> {\n    Ok(())\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Installer, StrideCategory::Spoofing).len(), 1);
    }

    #[test]
    fn installer_symlink_refusal_wired_passes() {
        let dir = scratch_dir("installer_symlink_refusal_wired");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "fn ensure_not_symlink() -> Result<(), String> { Ok(()) }\npub fn install() -> Result<(), String> {\n    ensure_not_symlink()?;\n    Ok(())\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Installer, StrideCategory::Spoofing).is_empty());
    }

    #[test]
    fn installer_process_exec_is_flagged() {
        let dir = scratch_dir("installer_process_exec");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub fn install() {\n    let _ = std::process::Command::new(\"sh\").status();\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Installer, StrideCategory::Tampering).len(), 1);
    }

    #[test]
    fn installer_unreceipted_action_constants_are_flagged() {
        let dir = scratch_dir("installer_unreceipted_actions");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub const INSTALL_ACTION: &str = \"x\";\npub const UNINSTALL_ACTION: &str = \"y\";\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Installer, StrideCategory::Repudiation).len(), 2);
    }

    #[test]
    fn installer_receipted_action_constants_pass() {
        let dir = scratch_dir("installer_receipted_actions");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub const INSTALL_ACTION: &str = \"x\";\npub const UNINSTALL_ACTION: &str = \"y\";\nfn mint(action: &str) {\n    let _ = action;\n}\npub fn install() {\n    mint(INSTALL_ACTION);\n}\npub fn uninstall() {\n    mint(UNINSTALL_ACTION);\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Installer, StrideCategory::Repudiation).is_empty());
    }

    #[test]
    fn installer_content_logging_is_flagged() {
        let dir = scratch_dir("installer_content_logging");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub fn install(content: &str) {\n    println!(\"{content}\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Installer, StrideCategory::InformationDisclosure).len(), 1);
    }

    #[test]
    fn installer_missing_symlink_metadata_use_is_flagged() {
        let dir = scratch_dir("installer_no_symlink_metadata");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub fn install() -> Result<(), String> {\n    Ok(())\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Installer, StrideCategory::DenialOfService).len(), 1);
    }

    #[test]
    fn installer_missing_root_containment_is_flagged_and_is_critical() {
        let dir = scratch_dir("installer_no_root_containment");
        write_file(
            &dir.join("crates/ll-agent/src/authority/installer.rs"),
            "pub fn install() -> Result<(), String> {\n    Ok(())\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Installer, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    // ---- Socket: seeded-violation + ordering tests ------------------------------

    fn write_socket(dir: &Path, body: &str) {
        write_file(&dir.join("crates/ll-daemon/src/socket.rs"), body);
    }

    fn write_runtime(dir: &Path, body: &str) {
        write_file(&dir.join("crates/ll-daemon/src/runtime.rs"), body);
    }

    #[test]
    fn socket_missing_owner_only_mode_is_flagged() {
        let dir = scratch_dir("socket_no_0600");
        write_socket(&dir, "pub fn bind_secure() {}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::Spoofing).len(), 1);
    }

    #[test]
    fn socket_stale_cleanup_without_type_check_is_flagged() {
        let dir = scratch_dir("socket_no_type_check");
        write_socket(&dir, "pub fn clear_stale_socket(path: &str) {\n    std::fs::remove_file(path).ok();\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::Tampering).len(), 2);
    }

    #[test]
    fn socket_stale_cleanup_with_type_check_passes() {
        let dir = scratch_dir("socket_with_type_check");
        write_socket(
            &dir,
            "pub fn clear_stale_socket(path: &str) {\n    if std::fs::symlink_metadata(path).map(|m| m.file_type().is_socket()).unwrap_or(false) {\n        std::fs::remove_file(path).ok();\n    }\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Socket, StrideCategory::Tampering).is_empty());
    }

    #[test]
    fn socket_eprintln_in_runtime_is_flagged() {
        let dir = scratch_dir("socket_eprintln");
        write_runtime(&dir, "pub fn run() {\n    eprintln!(\"daemon started\");\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::Repudiation).len(), 1);
    }

    #[test]
    fn socket_tmp_fallback_literal_is_flagged() {
        let dir = scratch_dir("socket_tmp_fallback");
        write_socket(&dir, "pub fn fallback_path() -> &'static str {\n    \"/tmp/lattice.sock\"\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::InformationDisclosure).len(), 1);
    }

    #[test]
    fn socket_bind_before_securing_parent_dir_is_flagged() {
        let dir = scratch_dir("socket_bind_before_secure_dir");
        write_socket(
            &dir,
            "pub fn bind_secure() {\n    let _l = UnixListener::bind(\"x\");\n    ensure_secure_parent_dir(\"y\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::DenialOfService).len(), 1);
    }

    #[test]
    fn socket_secure_dir_before_bind_passes_that_check() {
        let dir = scratch_dir("socket_secure_dir_before_bind");
        write_socket(
            &dir,
            "pub fn bind_secure() {\n    ensure_secure_parent_dir(\"y\");\n    let _l = UnixListener::bind(\"x\");\n    set_mode(0o600);\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Socket, StrideCategory::DenialOfService).is_empty());
    }

    #[test]
    fn socket_chmod_before_bind_is_flagged() {
        let dir = scratch_dir("socket_chmod_before_bind");
        write_socket(&dir, "pub fn bind_secure() {\n    set_mode(0o600);\n    let _l = UnixListener::bind(\"x\");\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Socket, StrideCategory::ElevationOfPrivilege).len(), 1);
    }

    #[test]
    fn socket_chmod_after_bind_passes_that_check() {
        let dir = scratch_dir("socket_chmod_after_bind");
        write_socket(&dir, "pub fn bind_secure() {\n    let _l = UnixListener::bind(\"x\");\n    set_mode(0o600);\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Socket, StrideCategory::ElevationOfPrivilege).is_empty());
    }

    // ---- Bridges: seeded-violation tests ----------------------------------------

    fn write_bridge_file(dir: &Path, name: &str, body: &str) {
        write_file(&dir.join(format!("crates/ll-comms/src/bridges/{name}")), body);
    }

    #[test]
    fn bridges_stringly_bridge_id_is_flagged() {
        let dir = scratch_dir("bridges_stringly_id");
        write_bridge_file(&dir, "probe.rs", "pub fn probe(bridge_id: String) {\n    let _ = bridge_id;\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Bridges, StrideCategory::Spoofing).len(), 1);
    }

    #[test]
    fn bridges_recorded_probe_construction_outside_tests_is_flagged() {
        let dir = scratch_dir("bridges_recorded_probe_prod");
        write_bridge_file(&dir, "probe.rs", "pub fn make() -> RecordedProbe {\n    RecordedProbe::new()\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Bridges, StrideCategory::Tampering).len(), 1);
    }

    #[test]
    fn bridges_recorded_probe_construction_inside_tests_is_exempt() {
        let dir = scratch_dir("bridges_recorded_probe_test");
        write_bridge_file(
            &dir,
            "probe.rs",
            "pub struct RecordedProbe;\n#[cfg(test)]\nmod tests {\n    use super::RecordedProbe;\n    #[test]\n    fn fixture() {\n        let _ = RecordedProbe::new();\n    }\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Bridges, StrideCategory::Tampering).is_empty());
    }

    #[test]
    fn bridges_missing_record_outcome_is_flagged() {
        let dir = scratch_dir("bridges_no_record_outcome");
        write_bridge_file(&dir, "pv2_registration.rs", "pub fn register() {}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Bridges, StrideCategory::Repudiation).len(), 1);
    }

    #[test]
    fn bridges_record_outcome_present_passes() {
        let dir = scratch_dir("bridges_record_outcome_present");
        write_bridge_file(
            &dir,
            "pv2_registration.rs",
            "pub fn register(client: &mut Client) {\n    client.record_outcome(0);\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Bridges, StrideCategory::Repudiation).is_empty());
    }

    #[test]
    fn bridges_inline_secret_in_url_is_flagged() {
        let dir = scratch_dir("bridges_inline_secret");
        write_bridge_file(
            &dir,
            "probe.rs",
            "pub fn url() -> String {\n    \"http://x/health?token=abc123\".to_string()\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Bridges, StrideCategory::InformationDisclosure).len(), 1);
    }

    #[test]
    fn bridges_unbounded_tcp_connect_is_flagged() {
        let dir = scratch_dir("bridges_unbounded_connect");
        write_bridge_file(
            &dir,
            "probe.rs",
            "pub fn connect() {\n    let _ = std::net::TcpStream::connect(\"x:1\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Bridges, StrideCategory::DenialOfService).len(), 1);
    }

    #[test]
    fn bridges_bounded_tcp_connect_timeout_passes() {
        let dir = scratch_dir("bridges_bounded_connect");
        write_bridge_file(
            &dir,
            "probe.rs",
            "pub fn connect() {\n    let _ = std::net::TcpStream::connect_timeout(&addr, d);\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Bridges, StrideCategory::DenialOfService).is_empty());
    }

    #[test]
    fn bridges_registration_opening_a_socket_is_flagged_and_is_critical() {
        let dir = scratch_dir("bridges_registration_opens_socket");
        write_bridge_file(
            &dir,
            "pv2_registration.rs",
            "pub fn register() {\n    let _ = std::net::TcpStream::connect(\"x:1\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Bridges, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn bridges_registration_without_socket_passes() {
        let dir = scratch_dir("bridges_registration_no_socket");
        write_bridge_file(&dir, "pv2_registration.rs", "pub fn register(sink: &mut dyn Sink) {\n    sink.submit();\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Bridges, StrideCategory::ElevationOfPrivilege).is_empty());
    }

    // ---- Dispatch: seeded-violation + ordering tests ----------------------------

    fn write_dispatch_file(dir: &Path, name: &str, body: &str) {
        write_file(&dir.join(format!("crates/ll-comms/src/dispatch/{name}")), body);
    }

    #[test]
    fn dispatch_bare_send_permit_construction_outside_permit_rs_is_flagged() {
        let dir = scratch_dir("dispatch_bare_permit");
        write_dispatch_file(&dir, "queue.rs", "pub fn forge() -> SendPermit {\n    SendPermit(())\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Dispatch, StrideCategory::Spoofing);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn dispatch_send_permit_construction_inside_permit_rs_is_exempt() {
        let dir = scratch_dir("dispatch_permit_rs_exempt");
        write_dispatch_file(&dir, "permit.rs", "pub struct SendPermit(());\nfn acquire() -> SendPermit {\n    SendPermit(())\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::Spoofing).is_empty());
    }

    #[test]
    fn dispatch_second_receipt_chain_definition_is_flagged() {
        let dir = scratch_dir("dispatch_second_receipt_chain");
        write_dispatch_file(&dir, "queue.rs", "struct ReceiptChain {\n    entries: Vec<u8>,\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Dispatch, StrideCategory::Tampering);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn dispatch_missing_readback_seal_reference_is_flagged() {
        let dir = scratch_dir("dispatch_no_readback_seal");
        write_dispatch_file(&dir, "queue.rs", "pub fn dispatch_one() {}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Dispatch, StrideCategory::Repudiation).len(), 1);
    }

    #[test]
    fn dispatch_readback_seal_referenced_twice_passes() {
        let dir = scratch_dir("dispatch_readback_seal_present");
        write_dispatch_file(
            &dir,
            "sink.rs",
            "pub struct ReadbackSealReceipt;\npub trait Sink {\n    fn seal(&self) -> ReadbackSealReceipt;\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::Repudiation).is_empty());
    }

    #[test]
    fn dispatch_error_carrying_raw_payload_text_is_flagged() {
        let dir = scratch_dir("dispatch_error_payload");
        write_dispatch_file(&dir, "error.rs", "pub enum DispatchError {\n    Bad(String), // payload\n}\n");
        // The comment above is masked away; use a non-comment occurrence instead.
        write_dispatch_file(&dir, "error.rs", "pub struct DispatchError {\n    payload: String,\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Dispatch, StrideCategory::InformationDisclosure).len(), 1);
    }

    #[test]
    fn dispatch_pacing_constant_unconsulted_is_flagged() {
        let dir = scratch_dir("dispatch_pacing_unconsulted");
        write_dispatch_file(&dir, "queue.rs", "pub const PACING_MS: u64 = 150;\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert_eq!(report.findings_for(Surface::Dispatch, StrideCategory::DenialOfService).len(), 1);
    }

    #[test]
    fn dispatch_pacing_constant_consulted_passes() {
        let dir = scratch_dir("dispatch_pacing_consulted");
        write_dispatch_file(
            &dir,
            "queue.rs",
            "pub const PACING_MS: u64 = 150;\nfn is_ready(now: u64, last: u64) -> bool {\n    now - last >= PACING_MS\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::DenialOfService).is_empty());
    }

    #[test]
    fn dispatch_sink_seal_before_permit_acquire_is_flagged() {
        let dir = scratch_dir("dispatch_seal_before_acquire");
        write_dispatch_file(
            &dir,
            "queue.rs",
            "pub fn dispatch_one(sink: &dyn Sink) {\n    sink.seal(\"d1\");\n    let _ = SendPermit::acquire(&d);\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn dispatch_permit_acquire_before_sink_seal_passes() {
        let dir = scratch_dir("dispatch_acquire_before_seal");
        write_dispatch_file(
            &dir,
            "queue.rs",
            "pub fn dispatch_one(sink: &dyn Sink) {\n    let _ = SendPermit::acquire(&d);\n    sink.seal(\"d1\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege).is_empty());
    }

    #[test]
    fn dispatch_missing_sink_seal_call_never_flags_the_ordering_check() {
        // No `sink.seal(` at all means there's nothing to order against --
        // this must not be misread as a violation.
        let dir = scratch_dir("dispatch_no_seal_call_at_all");
        write_dispatch_file(&dir, "queue.rs", "pub fn dispatch_one() {\n    let _ = SendPermit::acquire(&d);\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege).is_empty());
    }

    #[test]
    fn dispatch_ungated_sink_seal_in_a_sibling_file_is_flagged() {
        // LLBUG-008 (scope): the ordering check used to scan only queue.rs, so
        // an ungated `sink.seal(` added to ANY other dispatch-surface file
        // passed clean. It must now be caught wherever it lives.
        let dir = scratch_dir("dispatch_seal_sibling_file");
        write_dispatch_file(&dir, "delivery.rs", "pub fn deliver(sink: &dyn Sink) {\n    sink.seal(\"d1\");\n}\n");
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1, "an ungated seal in a sibling dispatch file must be flagged: {found:?}");
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn dispatch_second_ungated_seal_behind_a_gated_pair_is_flagged() {
        // LLBUG-008 (first-occurrence blind spot): a file whose FIRST acquire
        // correctly precedes its FIRST seal still hid a LATER seal with no
        // matching acquire. Two seals + one acquire now flags via the count
        // check.
        let dir = scratch_dir("dispatch_second_ungated_seal");
        write_dispatch_file(
            &dir,
            "queue.rs",
            "pub fn dispatch(sink: &dyn Sink) {\n    let _ = SendPermit::acquire(&d);\n    sink.seal(\"gated\");\n    sink.seal(\"ungated\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        let found = report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege);
        assert_eq!(found.len(), 1, "a second ungated seal must be flagged even behind a gated pair: {found:?}");
    }

    #[test]
    fn dispatch_one_acquire_per_seal_across_two_deliveries_passes() {
        // The count check must not false-positive the legitimate 1:1 shape:
        // two deliveries, each acquiring then sealing exactly once.
        let dir = scratch_dir("dispatch_two_gated_pairs");
        write_dispatch_file(
            &dir,
            "queue.rs",
            "pub fn a(sink: &dyn Sink) {\n    let _ = SendPermit::acquire(&d);\n    sink.seal(\"a\");\n}\npub fn b(sink: &dyn Sink) {\n    let _ = SendPermit::acquire(&d);\n    sink.seal(\"b\");\n}\n",
        );
        let report = run_stride_pass(&dir).expect("scan");
        assert!(report.findings_for(Surface::Dispatch, StrideCategory::ElevationOfPrivilege).is_empty());
    }

    // ---- Secrets scan -----------------------------------------------------------

    fn secrets_scratch(name: &str) -> PathBuf {
        scratch_dir(&format!("secrets_{name}"))
    }

    #[test]
    fn secrets_scan_flags_derived_debug_on_secret_named_struct() {
        let dir = secrets_scratch("derived_debug");
        write_file(
            &dir.join("crates/ll-router/src/leaky.rs"),
            "#[derive(Debug, Clone)]\npub struct MySecretToken {\n    value: String,\n}\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert_eq!(
            findings.iter().filter(|f| f.check_id == "secrets-no-derived-debug-on-secret-type").count(),
            1
        );
    }

    #[test]
    fn secrets_scan_flags_single_line_derive_debug_on_secret_named_struct() {
        // LLBUG-007/024: the forward scan started at idx+1 and so never
        // inspected the derive line itself, letting a one-line
        // `#[derive(Debug)] struct FooSecret(String);` (attribute + decl on
        // the SAME physical line) slip past the Critical leak check.
        let dir = secrets_scratch("single_line_derived_debug");
        write_file(
            &dir.join("crates/ll-router/src/inline.rs"),
            "#[derive(Debug)] pub struct FooSecret(String);\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert_eq!(
            findings.iter().filter(|f| f.check_id == "secrets-no-derived-debug-on-secret-type").count(),
            1,
            "a single-line derive+decl on a Secret-named type must be flagged: {findings:?}"
        );
    }

    #[test]
    fn secrets_scan_single_line_derive_debug_on_a_non_secret_type_passes() {
        // The single-line detection must not over-fire on a non-Secret type.
        let dir = secrets_scratch("single_line_non_secret");
        write_file(&dir.join("crates/ll-router/src/inline_ok.rs"), "#[derive(Debug)] pub struct PlainRow(u32);\n");
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.iter().all(|f| f.check_id != "secrets-no-derived-debug-on-secret-type"));
    }

    #[test]
    fn secrets_scan_hand_written_debug_on_secret_type_passes() {
        let dir = secrets_scratch("hand_written_debug");
        write_file(
            &dir.join("crates/ll-router/src/handle.rs"),
            "pub struct SecretHandle {\n    env_var_name: String,\n}\nimpl std::fmt::Debug for SecretHandle {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        f.debug_struct(\"SecretHandle\").finish()\n    }\n}\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.iter().all(|f| f.check_id != "secrets-no-derived-debug-on-secret-type"));
    }

    #[test]
    fn secrets_scan_derive_on_a_non_secret_type_passes() {
        let dir = secrets_scratch("derive_non_secret");
        write_file(&dir.join("crates/ll-router/src/plain.rs"), "#[derive(Debug, Clone)]\npub struct PlainConfig {\n    value: String,\n}\n");
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.iter().all(|f| f.check_id != "secrets-no-derived-debug-on-secret-type"));
    }

    #[test]
    fn secrets_scan_flags_resolved_secret_inlined_into_evidence() {
        let dir = secrets_scratch("evidence_resolve");
        write_file(
            &dir.join("crates/ll-router/src/leaky2.rs"),
            "pub fn mint(handle: &SecretHandle) {\n    let _ = Evidence::new(\"key\", handle.resolve().unwrap());\n}\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.check_id == "secrets-no-resolved-secret-inlined-into-evidence")
                .count(),
            1
        );
    }

    #[test]
    fn secrets_scan_evidence_without_resolve_on_same_line_passes() {
        let dir = secrets_scratch("evidence_no_resolve");
        write_file(
            &dir.join("crates/ll-router/src/clean2.rs"),
            "pub fn mint(handle: &SecretHandle) {\n    let value = handle.resolve();\n    let _ = Evidence::new(\"key\", \"redacted\");\n    let _ = value;\n}\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.iter().all(|f| f.check_id != "secrets-no-resolved-secret-inlined-into-evidence"));
    }

    #[test]
    fn secrets_scan_flags_raw_api_key_literal() {
        let dir = secrets_scratch("raw_literal");
        write_file(
            &dir.join("crates/ll-router/src/oops.rs"),
            "pub const KEY: &str = \"sk-ant-fakefakefakefakefakefakefakefake\";\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert_eq!(findings.iter().filter(|f| f.check_id == "secrets-no-raw-key-literal").count(), 1);
    }

    #[test]
    fn secrets_scan_env_var_name_only_secret_handle_passes() {
        let dir = secrets_scratch("env_var_name_only");
        write_file(
            &dir.join("crates/ll-router/src/handle2.rs"),
            "pub const ENV_NAME: &str = \"ANTHROPIC_API_KEY\";\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert_eq!(findings.iter().filter(|f| f.check_id == "secrets-no-raw-key-literal").count(), 0);
    }

    #[test]
    fn secrets_scan_seeded_violations_inside_cfg_test_are_exempt() {
        let dir = secrets_scratch("cfg_test_exempt");
        write_file(
            &dir.join("crates/ll-router/src/fixture.rs"),
            "pub fn ping() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fixture() {\n        let k = \"sk-ant-fakefakefakefakefakefakefakefake\";\n        assert!(!k.is_empty());\n    }\n}\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.is_empty());
    }

    #[test]
    fn secrets_scan_excludes_files_under_a_tests_directory() {
        let dir = secrets_scratch("tests_dir_excluded");
        write_file(
            &dir.join("crates/ll-router/tests/fixture.rs"),
            "pub const KEY: &str = \"sk-ant-fakefakefakefakefakefakefakefake\";\n",
        );
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.is_empty(), "a tests/ directory file must be excluded from the tree-wide scan");
    }

    #[test]
    fn secrets_scan_nonexistent_root_is_a_typed_error_never_a_clean_report() {
        // Finding 3 (remediation r2): a missing `workspace_root` handed to
        // `run_secrets_scan` must never be indistinguishable from a
        // genuinely clean tree-wide scan of a real tree -- mirrors
        // `run_stride_pass`'s own
        // `nonexistent_workspace_root_is_a_typed_error_never_a_clean_report`
        // test above. This test used to assert the OPPOSITE (an empty,
        // "clean" `Ok(vec![])`) -- that was the false-clean this
        // remediation closes, so the assertion itself had to change, not
        // just the production code.
        let dir = scratch_dir("secrets_nonexistent_root_parent");
        let missing = dir.join("does-not-exist");
        let err = run_secrets_scan(&missing).expect_err("a missing workspace root must be a typed error, never a clean report");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn secrets_scan_workspace_root_that_is_a_plain_file_is_a_typed_error() {
        let dir = scratch_dir("secrets_root_is_a_file");
        let file_root = dir.join("not-a-directory");
        write_file(&file_root, "not a directory\n");
        let err = run_secrets_scan(&file_root).expect_err("a non-directory workspace root must be a typed error");
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
    }

    #[test]
    fn secrets_scan_clean_tree_has_zero_findings() {
        let dir = secrets_scratch("clean_tree");
        write_file(&dir.join("crates/ll-router/src/clean.rs"), "pub fn ping() -> u32 {\n    1\n}\n");
        let findings = run_secrets_scan(&dir).expect("scan");
        assert!(findings.is_empty());
    }
}
