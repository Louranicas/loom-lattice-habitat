# LoomLattice End-to-End Security Hardening

Date: 2026-07-10

Status: implemented, deployed, restarted, and live-verified. Release authorization is determined
by the live GATE-LL-9 receipt and `scripts/security-gate.sh`, not this narrative status line.

## Scope and trust model

This pass covers the P0-P8 runtime and operator surfaces in `loom-lattice-habitat`: authority,
protocol decoding, daemon and observer Unix sockets, CLI lifecycle control, local probes, bay and
runbook discovery, Justfile proofing, Fabric, router/model-eval inputs, memory persistence and graph
export, observability privacy, STRIDE/secrets scanning, and GATE-LL-9 review provenance.

The supported runtime boundary is a single-owner Linux account. Zellij plugins additionally target
`wasm32-wasip1`. The owner account, kernel, and independently controlled review process remain trust
anchors. Remote or multi-user transport is not enabled by this pass.

## Control summary

| Boundary | Hardened behavior |
| --- | --- |
| Authority and actuation | `Decision` construction is type-sealed; send permits require a real authority resolution; future/stale/unreadable hook clocks fail closed; production runbook walking cannot cross an armed step. |
| Protocol | Envelopes reject unknown fields and invalid method names; IDs and response IDs are checked; request, response, wait, collection, and receipt growth are bounded. |
| Daemon UDS | Parent directories are descriptor-pinned, owner-checked, and mode `0700`; sockets are mode `0600`; symlink/non-socket/live-listener replacement is refused; clients are same-UID authenticated with `SO_PEERCRED`. |
| Receipt provenance | Socket callers cannot choose receipt actor or timestamp. The daemon derives `uds:uid=...:pid=...` from kernel credentials and stamps its own validated UTC time. |
| Resource exhaustion | Framing has explicit byte limits and I/O deadlines; per-connection requests and concurrent control connections are capped; observer slots are reserved before thread creation; long-lived receipt ledgers refuse at capacity. |
| Daemon stop | PID files are descriptor-relative, no-follow, regular-only, bounded, and strictly parsed. Linux stop pins the process with `pidfd_open`, verifies the socket listener PID/UID, then signals through the pidfd, closing PID-reuse and forged-PID-file kills. |
| Local probes | Only loopback endpoints are accepted; URL credentials, queries, fragments, control characters, invalid ports, and plaintext HTTPS downgrade are refused; HTTP/status parsing and bodies are bounded; health becomes green only on an explicit healthy signal. |
| Filesystem inputs | Bay manifests, snapshots, runbooks, Fabric patterns/pins, router specs/fixtures/registry, memory stores, and graph notes use descriptor-relative `O_NOFOLLOW` reads or atomic same-directory writes, regular-file checks, size/entry/depth caps, and symlink adversarial tests. |
| Durable memory | Writers serialize with an exclusive sibling lock, compare the on-disk tip before admission, refuse stale-handle lost updates, and roll back in-memory state after failed persistence. Graph audit detects body drift, duplicate IDs, missing notes, orphan notes, and broken bidirectional links. |
| Justfiles/runbooks | Static proof refuses unresolved `{{...}}` interpolation, write redirection hidden behind control clauses, and curl file-output flags. Armed runbook traversal remains test-only; production halts for external authorization. |
| Observability | Hub publication returns the exact frame inserted, avoiding a concurrent re-read race. Privacy filtering rejects secrets, long digests, and embedded paths under standard filesystem roots. Runtime logs and PID files are owner-only and atomically published. |
| Reasoning Memory HTTP | Host systemd exposes only `127.0.0.1:8130`; backend `18130` exists only inside a private service network namespace. A bounded allowlist gateway rejects browser origins, cross-site fetches, DNS-rebinding hosts, backend wildcard CORS, stalled client bodies, response-header injection, and backend responses that exceed one total deadline. |
| Runtime secrets | HMAC, Telegram, and Anthropic values were removed from the supervisor TOML and persisted as no-follow, owner-only secret files. Named launchers validate absolute owner-only executable targets before reading only each service's required values at exec time; target binaries are mode `0700`. |
| Service compartment | Reasoning Memory was removed from the broad habitat supervisor. Its dedicated service has an empty home view with three explicit bind paths, a private network, no capabilities, no-new-privileges, a seccomp allowlist, an owner-only backend executable, and systemd exposure score `1.4 OK`. |
| Security gate | The GATE-LL-9 receipt must use a production `GATE-LL-9-NNNN` id, contain exactly one lowercase SHA-256 digest of the reviewed source tree, and use action `GATE-LL-9:security-seal`; self-test ids/actions are refused. The digest traversal is no-follow, regular-only, byte/file/entry/depth bounded, and detects file or directory mutation while hashing. Receipt artifacts are excluded to avoid self-reference; the independently hashed judge artifact remains separately verified. Receipt-writing self-tests run only inside mode-0700 disposable repository copies. |
| Supply chain | `cargo-deny` evaluates the shipped Linux/WASI graph, denies unknown registries/git sources and wildcard registry dependencies, and passes advisories, bans, licenses, and sources. Frozen Zellij maintenance exceptions remain documented. |

## Defensive limits

- Daemon wire request: 1 MiB; response: 4 MiB; 256 requests per connection; 30-second I/O deadline.
- Active daemon control connections: 32.
- Server-side wait: 60 seconds maximum.
- Probe response: 64 KiB; HTTP status line: 1024 bytes.
- Runtime receipt chains and router advisory ledger: 100,000 entries.
- Security tree: 64 MiB per file, 512 MiB total, 100,000 files, 200,000 entries, depth 64.
- Domain-specific manifest, runbook, pattern, pin, registry, fixture, and snapshot readers carry their
  own smaller caps close to the parser they protect.

## Verification evidence

Executed against the final hardened working tree unless noted:

| Verification | Result |
| --- | --- |
| `cargo check --workspace --all-targets` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `cargo test --workspace` | PASS, including unit, integration, property, compile-fail, and doc tests |
| `cargo deny check` | PASS: advisories, bans, licenses, and sources; configured duplicate-version warnings remain non-blocking |
| Release library and integration stages | PASS |
| Release `ll-gate` anti-pattern scanner | PASS |
| GATE-LL-0 census and mirror read-only gate | PASS |
| Hermetic cargo-deny Goodhart guard | PASS: 14/14 |
| Aggregate `gate-stack` | DEGRADED: every executable check passed; only the pre-existing `schemas/*autolock*` P0 artifact is pending |
| `python3 scripts/security_tree_digest_test.py -v` | PASS: 9/9 adversarial tests |
| `python3 scripts/security_tree_digest.py .` | PASS on the real tree |
| `scripts/security-gate-selftest.sh` through its isolation runner | PASS: 28/28, including explicit self-test id/action refusal |
| `scripts/sho-verdict-import-selftest.sh` through its isolation runner | PASS: 7/7, zero failed or blocked |
| `scripts/seal-hermetic-selftest.sh` through its isolation runner | PASS: 9/9, zero failed or blocked |
| Focused `ll-memory` suite | PASS: 307/307 |
| Focused legacy daemon snapshot suite | PASS: 22/22 |
| Focused daemon lifecycle suite | PASS: 50 passed, 1 ignored |
| Focused router suite | PASS: 560+ tests |
| Focused STRIDE integration suite | PASS: 32/32 |
| Runtime hardening Python suite | PASS: 40/40 with `ResourceWarning` promoted to error |
| Focused `ll-daemon` socket suite | PASS: 67/67; zero test directories before and after |
| Live Reasoning Memory policy probes | PASS: loopback health 200; cross-origin 403; rebinding Host 421; no CORS header |
| Live network isolation | PASS: host shows only `127.0.0.1:8130`; host/LAN `18130` and LAN `8130` refuse connections |
| Live filesystem isolation | PASS: service cannot see habitat secrets or workspace; only backend binary and memory state are visible |
| Live supervisor census | PASS: 19 configured services running/healthy; 4 stopped services are explicitly `auto_start=false`; 0 failed |

`scripts/selftest-isolated-copy.sh` makes an owner-private repository copy, restores mode `0700`
after `rsync`, excludes release-phase
receipts and state artifacts, retains the valid lineage through GATE-LL-7, and re-execs each
receipt/state-mutating self-test there. An ungraceful termination can therefore leave only a
private `/tmp` copy. No production receipt or verdict artifact is created, moved, or replaced.

## Runtime remediation deployment

The July 10 live review found Reasoning Memory bound to `0.0.0.0:8130`, inline supervisor secrets,
insufficient service compartmentalization, two deleted test binaries still running, and 7,180
stale socket-test directories. The deployed remediation is operated through
[`runbooks/reasoning-memory-hardening.md`](runbooks/reasoning-memory-hardening.md).

The two stale July 6 test processes exited on `SIGTERM`; all six associated Unix listeners closed.
The cleanup removed only UID-1000 real directories matching the exact
`ll-daemon-socket-test-*` basename. `TestDir` wraps a randomized, atomically created
`tempfile::TempDir`, and the 67-test regression suite left the post-test count at zero.

## Receipt and release workflow

Historical receipt `GATE-LL-9-0001-pass.json` predates source-tree binding and cannot authorize a
changed tree. A current successor is valid only when `scripts/security-gate.sh --json` reports
`tree_digest_status=match`, independently verifies its verdict artifact, pins its `hash_prev` to
the real GATE-LL-7 tip, and exits zero. This live gate result is authoritative.

For every changed tree:

1. Freeze the intended source tree and compute `scripts/security_tree_digest.py`.
2. Obtain a fresh independent cross-family security review of that exact digest.
3. Mint a successor GATE-LL-9 receipt carrying exactly one `reviewed_tree_sha256=<digest>` evidence
   item and the independently hashed verdict artifact.
4. Re-run `scripts/security-gate.sh --json`, the full gate stack, and deployment-specific smoke and
   soak checks.
5. Deploy/restart only through the operator-approved runbook; do not reuse the stale receipt.

## Immutable audit authority amendment — Policy A (2026-07-13)

The operator ratified one generic supersession predicate for committed ULTRAMAP audit: a current topology head may supersede an exact receipt in the same gate only through an object-shaped, hash-covered `links` entry with exact lowercase kind `supersedes`. Both source and target must come from the pinned committed snapshot and independently pass receipt-hash verification before the target is excluded from committed head candidacy.

The parser preserves object-versus-string provenance and fails closed on normalized/plain-string claims, wrong case, extra or duplicate members, malformed annotated target values, missing/cross-gate/self targets, non-head sources, sources that are themselves suppressed, duplicate declarations, multiple superseders, and cycles. The target's complete local predecessor lineage verifies before suppression, and the target stays in the full corpus for ownership, predecessor, and hash verification. Live extraction does not interpret supersession. The accepted repository-commit trust residual is RISK-012.

The same audit exposed four duplicate IDs in `gates/receipts/spike`: unsealed construction inputs duplicated their sealed members in `spike-chain.json`. The correction preserves the four input blobs under `spike/inputs/`, updates the producer to mint there, and keeps the unchanged validated chain as the sole direct authority document. Duplicate-ID refusal was not weakened.

## Residual risk

The authoritative residual list is [`risk-register.md`](risk-register.md). No unaccepted Critical
or High finding is open. The material remaining items are:

- a breaking memory-chain format migration is required to include authority/confidence/TTL metadata
  in each capsule hash;
- same-owner processes share the UDS trust boundary;
- native same-host processes share the loopback Reasoning Memory client boundary;
- local receipt hashes are integrity links, not signatures rooted outside the repository;
- two historical test-isolation races remain low-severity harness debt;
- frozen Zellij dependencies retain documented unmaintained transitive crates and duplicate versions;
- one memory-store parent-open path still conflates missing and unreadable for diagnostics, while
  the subsequent write fails closed.
