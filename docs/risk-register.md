# Risk Register — `GATE-LL-9` STRIDE + Secrets Scan Residuals (T8.1) · P8 · 2026-07-10

> Back to: `gates/gate-map.snapshot.toml` (`GATE-LL-9` row) · `crates/ll-gate/src/stride.rs` ·
> `crates/ll-gate/tests/stride.rs` · `DESIGN_P7.md` (prior-phase residuals carried forward below).

## Purpose

`GATE-LL-9`'s hermetic criteria (`gates/gate-map.snapshot.toml`) name a BLOCK rule: Critical/High
STRIDE or secrets-scan findings must number **zero** before the gate can seal. Medium/Low findings
are explicitly tracked here instead of blocking (`"Critical/High = 0 open (BLOCK rule); Medium/Low
-> risk register (T8.1)"`). This document is the register that criterion points to. Every entry
below either (a) was found live by `ll_gate::stride::{run_stride_pass, run_secrets_scan}` running
against the real, shipped `loom-lattice-habitat` tree (reproducible: `cargo test -p ll-gate --test
stride real_tree_stride_pass_is_clean_after_the_socket_residual_was_closed`), or (b) is a
pre-existing residual carried forward from an earlier phase's own honest-residuals section, for
which this fiber (T8.1, STRIDE/security) does not own the affected file and therefore does not
attempt a fix — per this fiber's own build law: "Critical/High findings = report ... (DO NOT fix
files you don't own); Medium/Low -> append to docs/risk-register.md."

## Current posture (2026-07-10 hardening pass)

The end-to-end hardening pass is recorded in
[`security-hardening-2026-07-10.md`](security-hardening-2026-07-10.md). The live STRIDE and
secrets scanners report zero findings, and the workspace compiles, passes strict Clippy, and
passes its full test suite. Historical receipt `GATE-LL-9-0001` is **stale by construction**: it
predates the `reviewed_tree_sha256` evidence requirement and cannot authorize a changed tree. Only
a successor whose reviewed digest and independently hashed cross-family verdict pass the live
`scripts/security-gate.sh --json` checks can authorize the current tree.

No Critical or High residual is open. Current accepted/deferred residuals are RISK-002,
RISK-003, and RISK-005 through RISK-011 below (RISK-010 and RISK-011 appended 2026-07-13 from the
ULTRAMAP hardening pass — see their entries). Closed historical findings are retained for audit
provenance under `HIST-*` identifiers so they cannot be confused with the open register.

As of this writing, **zero STRIDE/secrets findings exist** on the real tree (the sole prior Medium
residual, RISK-001, has since been closed at the source — see its entry) — so `GATE-LL-9`'s BLOCK
rule (Critical/High = 0) is satisfied with room to spare. See `real_tree_stride_pass_has_zero_block_count`,
`real_tree_stride_pass_is_clean_after_the_socket_residual_was_closed`, and `real_tree_secrets_scan_is_clean`
in `crates/ll-gate/tests/stride.rs` for the live, regression-pinned proof. The Socket-surface entry
below is now CLOSED; the remaining entries are pre-existing Low residuals carried forward from earlier
phases (outside this gate's five named surfaces).

## Live runtime findings closed on 2026-07-10

### HIST-004 -- Reasoning Memory remotely exposed without authentication (HIGH, CLOSED)

The binary service was reachable at `0.0.0.0:8130`; unauthenticated memory reads returned data and
the backend emitted `Access-Control-Allow-Origin: *`. The deployment now has a host-namespace
systemd socket bound only to `127.0.0.1:8130`. The policy gateway and managed backend share a
private network namespace, so backend port `18130` does not exist in the host namespace. Live
negative probes refused the host LAN address on both ports and refused host loopback on `18130`.
The gateway strips CORS and rejects every `Origin`, cross-site fetch metadata, and non-local Host
value before proxying. Native same-host client trust remains explicitly tracked as RISK-009.

### HIST-005 -- Inline secrets and broad Reasoning Memory authority (MEDIUM, CLOSED)

The active supervisor TOML held long-lived HMAC, bot, and API values inline. They now reside in
no-follow owner-only files under `~/.config/habitat`; named launchers load only the values required
by ORAC and Telegram immediately before exec. Reasoning Memory no longer runs under the umbrella
supervisor. Its dedicated systemd service has no-new-privileges, no capabilities, a private
network, seccomp syscall allowlisting, strict system protection, and an empty home view containing
only the gateway, backend, and memory state. Live namespace inspection confirmed that the habitat
HMAC secret and workspace are not visible. The backend executable is owner-only mode `0700`, and
the gateway refuses a group/other-writable replacement. Systemd reports exposure level `1.4 OK`.

### HIST-006 -- Deleted socket-test processes and `/tmp` residue (LOW, CLOSED)

Two July 6 `ll_daemon` test processes running a deleted binary retained six owner-only test
listeners, and 7,180 owner-owned socket-test directories remained under `/tmp`. Both exact PIDs
exited on `SIGTERM`, their listeners disappeared, and exact-name/owner/type constrained cleanup
reduced the directory count to zero. The test helper now uses `tempfile::TempDir` for atomically
created, randomized, owner-private directories and RAII cleanup; all 67 socket tests pass and leave
the count at zero.

### HIST-007 -- Self-test receipts shared the production release tree (HIGH, CLOSED)

Three security self-tests previously wrote chain-valid fixture receipts into the repository's real
`gates/receipts/gate-ll-9` directory and relied on an `EXIT` trap for removal. A kill, OOM event,
or host crash could leave a fixture behind; the production gate also did not distinguish an
`action=selftest` receipt from release evidence. Every receipt/state-mutating self-test now
re-execs through `scripts/selftest-isolated-copy.sh`, which copies the required source and receipt
lineage into a disposable root, restores that root to mode `0700` after `rsync`, and only then
executes copied code. The production gate also requires the numeric `GATE-LL-9-NNNN` id shape and
action `GATE-LL-9:security-seal`. The 28-check gate,
7-check verdict-import, and 9-check seal-hermetic suites pass; post-run inspection confirmed that
no fixture appeared in production state or receipts.

### HIST-008 -- Runtime migration and gateway boundedness gaps (MEDIUM/LOW, CLOSED)

The hardening installer could copy a secret from a TOML inline table without removing the original
assignment, and it replaced existing service arguments. It now refuses an unremovable parsed
secret, verifies that no sensitive key survives, preserves validated target arguments, checks the
full secure-launcher prefix, and runs all deployment postconditions before reporting success.
Secret-loading launchers validate an absolute, owner-controlled, owner-executable target before
reading a secret; deployment tightens both target binaries to mode `0700`. Hash-only deployment
manifests are explicitly audit records, not mislabeled backups. The gateway now bounds stalled
client bodies, enforces one total backend-response deadline, refuses unsafe request Content-Type
values, and maps unsafe backend Content-Type values to `application/octet-stream`. Regression
coverage is included in the 40-test Python suite.

## Earlier phase entries

### RISK-001 (Medium) — `ll-daemon::socket::bind` never secures its parent directory before `bind(2)` — **CLOSED**

> **CLOSED (LLBUG-009 pass, 2026-07-10):** the suggested remediation (a) below was applied at the
> source — `socket::bind` is no longer a `pub fn`; it is now a `#[cfg(test)]`-only alias
> (`crates/ll-daemon/src/socket.rs:301`) that delegates to `bind_secure`. The umask-window-open path
> is therefore unreachable AND no longer a public footgun, and the `socket-parent-dir-secured-before-bind`
> ordering check no longer fires on the real tree. The live pin (renamed
> `real_tree_stride_pass_is_clean_after_the_socket_residual_was_closed`) now asserts the real tree
> carries **zero** STRIDE findings. The finding detail below is retained for provenance.

- **Surface / category:** Socket (`ll-daemon::socket` + `ll-daemon::runtime`) / Denial of Service.
- **Check:** `socket-parent-dir-secured-before-bind` (`crates/ll-gate/src/stride.rs`).
- **Location:** `crates/ll-daemon/src/socket.rs:158` (`pub fn bind`).
- **Finding:** `ll-daemon/src/socket.rs` exports two `pub fn`s that construct a `UnixListener` at a
  given path: `bind` (line 158, the older, looser-behavior function) and `bind_secure` (line 228,
  the umask-window-closed hardened function — its own doc states plainly: "This is the secure
  counterpart to `bind` ... the real `lattice.sock` daemon entry point uses this one"). `bind`
  never calls `ensure_secure_parent_dir` at all before its own `UnixListener::bind` call, so a
  caller reaching for `bind` instead of `bind_secure` gets the umask-window-open behavior
  `bind_secure`'s doc explicitly names as the vulnerability it closes.
- **Why Medium, not High/Critical:** the real, live daemon entry point
  (`crates/ll-daemon/src/runtime.rs:394`) exclusively calls `socket::bind_secure` — verified live
  (`rg -n 'socket::bind_secure' crates/ll-daemon/src/runtime.rs` — the only non-test call site in
  the crate). Every non-test call to the bare `bind` anywhere in the workspace today is inside
  `ll-daemon/src/socket.rs`'s own `#[cfg(test)] mod tests` (verified: `rg -n '\bbind\(' crates/
  ll-daemon/src/socket.rs` shows every hit at line >= 497, inside the test module starting at line
  321). So the umask-window-open path is **not reachable from any current production code path** —
  the residual is that `bind` remains a `pub fn`, a live *latent* footgun for any future caller
  (in this crate or a downstream one) who imports `bind` instead of `bind_secure` without reading
  either doc closely.
- **Not fixed here:** `ll-daemon/src/socket.rs` is outside this fiber's (F1, T8.1) file lease
  (`crates/ll-gate/{src/stride.rs, src/lib.rs module line, tests/stride.rs}` +
  `docs/risk-register.md` only); `socket.rs` is also not on the `p8-frozen-surfaces.md5` list, so a
  future fiber that DOES own it may address this directly.
- **Suggested remediation (for whichever fiber next touches `ll-daemon::socket`):** either (a)
  narrow `bind`'s visibility to `pub(crate)` (or remove it) once its only remaining callers are its
  own tests, forcing every external caller through `bind_secure`; or (b) fold `bind`'s body into
  calling `ensure_secure_parent_dir` unconditionally too, collapsing the two functions into one
  hardened path with no looser sibling. Either closes this finding to zero without touching
  `bind_secure` itself.
- **Regression pin:** now `crates/ll-gate/tests/stride.rs::
  real_tree_stride_pass_is_clean_after_the_socket_residual_was_closed` asserts the real tree carries
  ZERO findings (this residual having been closed) — if a future edit reintroduces this or any other
  finding, that test fails and forces conscious triage rather than silent drift in either direction.

### RISK-002 (Low) — `ll-memory/src/store.rs` `persist` still conflates missing-vs-unreadable parent-open (carried forward, P7)

- **Surface:** not one of `GATE-LL-9`'s five named surfaces (ll-memory is outside this gate's
  scope); carried forward here only because it is an open, undischarged Low finding from the prior
  phase's own honest-residuals section and this register is the natural place to keep it visible
  going into P8.
- **Source:** `DESIGN_P7.md` ("Honest residuals"): `ll-memory/src/store.rs` `persist` (~:266-274)
  "still conflates missing-vs-unreadable parent-open — but it is a WRITE path that fail-closes via
  `StoreError::Write` (not a gate false-green); diagnostic-classification debt only." Also recorded
  at `gates/receipts/gate-ll-6/STATUS.md`.
- **Status:** open (Luke @ 0.A door, per `DESIGN_P7.md`'s own "Luke doors" list: "store.rs:274
  persist LOW — diagnostic-classification hardening on the write path"). Not owned by this fiber;
  `ll-memory` is not one of `GATE-LL-9`'s five named surfaces and its `fdio.rs`/`store.rs` files are
  on `state/loomlattice/p8-frozen-surfaces.md5` (consume-only).

### RISK-003 (Low) — Two pre-existing concurrency-race test flakes (carried forward, P6/P7)

- **Location:** `crates/ll-cli/src/cmd/skill.rs` (env-var test), `crates/ll-cli/src/profiles/
  store.rs` (`TMP_NAME_COUNTER` test).
- **Source:** `DESIGN_P6.md` ("Pre-existing unrelated `cmd/skill.rs` env-var test flake (0/15
  repro, outside P6 scope)"); `DESIGN_P7.md` and `gates/receipts/gate-ll-6/STATUS.md` ("2
  pre-existing concurrency-race test flakes in untouched files ... both pass single-threaded, not
  P7 regressions").
- **Status:** both files are untouched by this fiber; `profiles/store.rs` is additionally on
  `state/loomlattice/p8-frozen-surfaces.md5` (consume-only). Both tests pass reliably under
  single-threaded execution (`cargo test -- --test-threads=1`); the flake is a test-harness
  parallelism artifact (shared env var / shared temp-name counter across concurrently-run tests in
  the same binary), not a production defect, and not new to this build.

## Methodology note

`run_stride_pass` and `run_secrets_scan` (`crates/ll-gate/src/stride.rs`) are deterministic,
source-grounded scanners (banned-pattern scans and structural "required marker present /
correctly ordered" assertions), the same two shapes `crate::patterns` already established for
`GATE-LL-0`'s T0.6 anti-pattern scanner. Both scanners were run against the real, shipped workspace
tree (not a fixture) to produce this register; `crates/ll-gate/tests/stride.rs` pins the exact
result (zero Critical/High, zero STRIDE findings now that the one Medium residual above is closed,
zero secrets-scan findings) as a live regression guard — any future change to either the scanned
surfaces or the checks themselves that shifts this result will fail that test and require a conscious
update to this document, never a silent drift in either direction.

## HIST-001 — `live_cross_family_sho_detail` log echo (LOW, defence-in-depth, CLOSED)

**Class:** log injection / shortcut-over-ground-truth.
**Found:** P8 main loop (self-disclosed to the cross-family SHO before it judged the round).

`scripts/security-gate.sh` echoed the receipt's free-form `live_cross_family_sho_detail`
value raw into `ll_log`. `ll_log` emits one `\n`-terminated line, and `scripts/seal.sh`
captures the security-gate's log and `sed`-indents it into the seal transcript a human
reads. A `detail` value carrying an embedded newline forged a line **byte-identical** to
the gate's own real success message (`[security-gate] PASS (b.3.hash) receipt sha256
verified`); an embedded `\033` could emit ANSI escapes over already-printed text.

**Severity LOW, not blocking, and the reasoning matters:** no machine decision consumes
that log — `seal.sh` gates on security-gate.sh's **exit code** (`if ! ( ... ) >"$log"`)
and only re-prints the text — and writing the `detail` field already presupposes the
ability to write the receipt being verified. The exposure is deceiving a *human* reading
a transcript they trust.

**Closed anyway** (`ll_sanitize_for_log`, `scripts/gate-common.sh`): drops every
non-printable byte and truncates to 200 chars, at the **sink** only — the raw value stays
raw on the JSON path where `jq --arg` escapes it correctly. Pinned by
`chk_detail_cannot_inject_a_forged_log_line` (`scripts/security-gate-selftest.sh`), which
reproduces the pre-fix injection inline and asserts 0 forged lines / exactly 1 log line /
no ESC byte afterwards.

## HIST-002 — `at_seal_test_count` recorded the last crate, not the workspace total (was HIGH, CLOSED pre-mint)

**Class:** receipt integrity / the P5 receipt-vs-tree-drift scar, re-instantiated by the
very code whose comment claimed to close it.
**Found:** P8 main loop, independently, while auditing `seal.sh`'s use of the captured
security-gate log. `seal.sh` had never been run without `--check`, so **nothing was ever
minted** with the bad value.

`scripts/seal.sh` computed the GATE-LL-SEAL receipt's `at_seal_test_count` as:

    cargo test --workspace --lib 2>/dev/null | grep -oE '[0-9]+ passed' | tail -1 | ...

Two defects, both measured live:
1. `tail -1` took the **last crate's** count. Measured: **146**, while **6975** tests pass
   across **18** crates — the final seal receipt of the entire campaign would have carried
   a test count wrong by ~48x.
2. Piping cargo into `grep` made `$?` belong to the last pipe stage, so a **failing** test
   run still yielded a plausible number (the charter's `${PIPESTATUS[0]}` scar).

**Closed:** the count is now summed across every `test result:` line via `awk`, and the run
is a bare command substitution whose status **is** cargo's — a non-zero exit is
`SealRefused`, because a tree whose tests do not pass must never be sealed. Scope is
disclosed in-code: `--lib` (6975) is deliberately narrower than the 4-stage gate's
`cargo test --workspace` (7732); the two are not to be reconciled.

Pinned by `chk_at_seal_test_count_sums_all_crates` + `chk_at_seal_test_count_is_fail_closed`
(`scripts/seal-hermetic-selftest.sh`). Both structural pins read a **code-only** view of
`seal.sh` (full-line comments stripped) — without that, the in-code comment documenting the
pre-fix `tail -1` shape trips the pin forbidding it. Observed live: the pin failed on its
first run for exactly that reason, which is also the proof it is non-vacuous. Verified to
still bite against a genuinely reverted copy with the comments left intact.

## HIST-003 — gate-map `required_receipts` prose says `lattice.receipt.v1`; as-built gate seals are `fable.receipt.v1` (LOW, docs drift, CLOSED)

**Class:** documentation drift / SSOT-mirror coupling.
**Found:** S1009370 Path C execution (main loop), while reconciling the seal machinery to
Luke @ 0.A's Path C ruling (canonical gate seals = the hand-minted fable lineage).

Three rows in `gates/gate-map.snapshot.toml` (`GATE-LL-0` :125, `GATE-LL-SEAL` :400,
`GATE-LL-10-STUB` :433) describe gate receipts as "`lattice.receipt.v1`, chain-linked" in
their `required_receipts` prose. As-built — and as ratified by the Path C ruling — every
gate seal on disk is `fable.receipt.v1` (41 receipts, `scripts/fable_chain.py verify`
clean). The `hermetic_criteria` mention at :118 is NOT drift (it describes the runtime
schema's own T0.3 validation tests, which remain lattice and green).

**Why LOW and deferred rather than fixed here:** no machine decision reads that prose —
`seal.sh` consumes only `[mvp].hermetic_gates` + receipt-presence globs, and
`security-gate.sh` (b.4) enforces the fable schema + lineage pin directly. But
`scripts/seal-reconcile.sh` leg 1 compares the snapshot's `id + required_receipts` rows
against BOTH the corpus SSOT (`../loom-lattice/gates/gate-map.toml`) AND the Rust fixture
(`ll-comms` `receipt_coverage` `expected.rs`) — so the wording cannot be amended in one
mirror without amending all three together, and the third is Rust (full re-gate). Amending
mid-judging-window would also move audit-surface bytes under the judge. The amendment is a
single, mechanical three-mirror pass to run post-seal (or at Luke's door), recorded here so
it is conscious debt, never silent drift.

### HIST-003 closure (2026-07-10, S1009370 door 4a)
All three mirrors amended TOGETHER (`lattice.receipt.v1` → `fable.receipt.v1` in the three
`required_receipts` prose rows: GATE-LL-0 / GATE-LL-SEAL / GATE-LL-10-STUB): corpus SSOT
`../loom-lattice/gates/gate-map.toml` + vendored `gates/gate-map.snapshot.toml` + the Rust
fixture `crates/ll-comms/src/receipt_coverage/expected.rs`. Verified: `just seal-reconcile`
**PASS both legs** (snapshot == expected.rs, 17 gates; snapshot body == corpus SSOT) ·
receipt_coverage tests 82 passed · full 4-stage gate GREEN (check=0 clippy(--all-targets)=0
pedantic=0; **7732 passed / 0 failed / 3 ignored**). The :118 `hermetic_criteria` mention of
`lattice.receipt.v1` is NOT drift and was deliberately left (it describes the runtime
schema's own T0.3 validation tests, which remain lattice and green).

## RISK-005 — `content_hash` seals only `{content, prev_hash}`: `authority`/`confidence`/`ttl_ms` are outside the tamper-evident envelope (LOW, DEFERRED — chain-format migration is a one-way door)

Found by the S1009371 full-stack bug hunt (**LLBUG-027**). `hash_capsule`
(`crates/ll-memory/src/capsule.rs:141`) covers `content` + `prev_hash` only, so an
in-place edit of `capsules.json` flipping one capsule's `"authority":"advisory"` to
`"authoritative"` (leaving `content`/`content_hash` untouched) passes
`CapsuleStore::open`'s full `validate()` + `verify_chain()` clean, and `recall()`
then reports the demoted memory as ground truth. The equivalent *content* edit IS
caught (`verify_self` mismatch) — the asymmetry is the finding.

**Why deferred, not fixed:** widening the hash's coverage changes what
`content_hash` means, which invalidates every persisted chain on disk — a
breaking schema migration (re-hash + re-link or dual-format acceptance window)
that is Luke's one-way door, not a maintenance fix. Severity stays LOW because
an attacker with the same local file-write access could also recompute the
unkeyed tail hashes to defeat content sealing; the chain is tamper-*evident*
against accident and casual edits, not keyed-MAC tamper-*proof*.

**Interim posture (shipped with the LLBUG fixes, 2026-07-10):** admission now
holds an exclusive advisory flock and re-checks the on-disk tip
(`StoreError::ConcurrentModification`), and a failed persist rolls back the
in-memory tip (LLBUG-013/028) — narrowing the unsupervised-write surface the
authority flip would ride on. Full fix rides the next ratified chain-format
bump (fold `authority`, `confidence`, `ttl_ms` into `hash_capsule`, migrate
stores at open with an explicit, receipted rewrite).

## RISK-006 — owner-account Unix-socket trust boundary (LOW, ACCEPTED)

The daemon and observer sockets are created under an owner-only directory, refuse unsafe path
components and live-listener replacement, and authenticate peers with `SO_PEERCRED`. Receipt
actors are derived from the peer UID/PID and receipt timestamps from the daemon clock. This
authenticates the operating-system account, not an individual process: any process already running
as the lattice owner can connect. Per-process allowlisting or cryptographic client identities would
add key lifecycle and recovery machinery not present in the current single-owner architecture.
Revisit before exposing the socket through a group-writable directory, container boundary, remote
transport, or multi-user host.

## RISK-007 — local security receipts are integrity-linked, not externally signed (MEDIUM, ACCEPTED)

`reviewed_tree_sha256` now binds a GATE-LL-9 verdict to a bounded, no-follow, stable snapshot of the
current source tree, while the fable chain detects accidental or partial receipt edits. The digest
and receipt hashes remain unkeyed. An actor with write access to the repository, verdict artifact,
and receipt chain can fabricate a self-consistent replacement. Independent cross-family review and
operator control of the repository remain process-trust requirements. A future higher-assurance
deployment should sign the tree digest and verdict with a key held outside the repository and
verify it against a configured trust root.

## RISK-008 — frozen Zellij transitive maintenance debt (LOW, ACCEPTED)

The shipped dependency graph is explicitly scoped to `x86_64-unknown-linux-gnu` and
`wasm32-wasip1`; `cargo deny check` reports advisories, bans, licenses, and sources clean. The
D7-frozen Zellij dependency still pulls several duplicate versions and three documented
unmaintained (not vulnerability) advisories: `async-std`, `atty`, and `proc-macro-error`. They are
accepted in `deny.toml` because moving them requires moving the patched Zellij substrate. Re-triage
immediately if any advisory is upgraded to a vulnerability, a supported target changes, or the
Zellij pin is legitimately replaced.

## RISK-009 -- loopback Reasoning Memory client trust boundary (LOW, ACCEPTED)

The hardened gateway removes remote and browser-origin access, but its TCP listener authenticates
the host boundary rather than an individual native process. A process able to connect to the
host's `127.0.0.1:8130` can use the allowlisted read and write API. This is accepted for the current
single-owner host architecture and mirrors the owner-account trust decision in RISK-006. Before a
multi-user deployment, container port forwarding, or remote transport is permitted, replace the
TCP client boundary with an owner-only Unix socket and `SO_PEERCRED`, or introduce a managed client
credential with rotation and update every caller. Loopback binding alone must not be presented as
per-process authentication.

## RISK-010 -- ULTRAMAP repository pathname-identity race between separate Git invocations (LOW, accepted in the 2026-07-12 ULTRAMAP hardening receipt)

Recorded 2026-07-13 per this register's own Medium/Low append law from
`state/ultramap/ZENGUARD-HARDENING-RECEIPT-2026-07-12.md` ("Operational residual"); the acceptance
decision and rationale live in that receipt — this entry adds visibility, not new acceptance
authority. A sufficiently privileged concurrent actor can replace the repository's pathname
identity between separate Git invocations of the ULTRAMAP audit; object-level operations otherwise
pin the commit and fail closed. Revisit if the audit is ever run on a host where another
principal can move or swap the repository path mid-run.

## RISK-011 -- ULTRAMAP root-package `.` conservative over-inclusion (LOW, accepted in the 2026-07-12 ULTRAMAP hardening receipt)

Recorded 2026-07-13 from the same receipt ("Conservative coverage residual"), on the same
no-new-acceptance-authority basis as RISK-010. A hybrid workspace whose root package is the member
`.` can over-include committed Rust that sits outside Cargo target roots. The failure direction is
conservative: it can add extra committed graph content, but it never admits mutable or untracked
authority into the audited graph.

## RISK-012 -- committed supersession trusts repository commit authority, not an external signer (HIGH, OPERATOR-ACCEPTED)

Accepted explicitly by the operator on 2026-07-13 as Policy A for the immutable ULTRAMAP receipt
audit. A principal who can land an arbitrary commit can mint internally consistent source and
target receipts plus an exact same-gate `links:supersedes` declaration. The implementation limits
that authority to a pinned committed snapshot and requires strict object shape, current-head
source, canonical gate/receipt IDs, source/target hash validity, exact local target resolution, and
no self-link, duplicate declaration, multiple superseder, cycle, or declaration from a source that
is itself superseded. The target's complete local predecessor lineage verifies before suppression.
Supersession removes only the target from head candidacy; it cannot delete the target from integrity
or predecessor verification.
Mutable/live extraction never interprets the declaration.

This is complete mediation inside the selected repository-authority model, not cryptographic writer
authentication. Re-open this acceptance before untrusted contributors receive merge access, before
receipts cross independently administered repositories, or when protected-branch controls cease to
be the intended adjudication boundary. The stronger replacement is a generic signed or approver-
allowlisted supersession contract; do not add gate-specific or actor-name exceptions.

## ULTRAMAP posture note (2026-07-13) -- implementation sealed; campaign gates remain

The 2026-07-12 hardening implementation subsequently received a fresh cache-bypassed independent
SOL seal with no unresolved HIGH/MEDIUM. Policy A and the spike-input authority correction are a
later change and therefore require their own post-change outside-context seal before inheriting that
claim. Deep-Diff-Forge remains `available_dirty`, so GATE-20 is not green. No campaign/deployment-
green claim is made until the real committed audit, post-change judge, DDF cleanliness gate, and
remaining external roster gates are all satisfied.
