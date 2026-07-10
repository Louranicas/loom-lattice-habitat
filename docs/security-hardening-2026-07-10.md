# LoomLattice End-to-End Security Hardening

Date: 2026-07-10

Status: implemented and verified in the working tree; not deployed, restarted, pushed, or sealed.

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
| Security gate | The GATE-LL-9 receipt must contain exactly one lowercase SHA-256 digest of the reviewed source tree. The digest traversal is no-follow, regular-only, byte/file/entry/depth bounded, and detects file or directory mutation while hashing. Receipt artifacts are excluded to avoid self-reference; the independently hashed judge artifact remains separately verified. |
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
| `scripts/security-gate-selftest.sh` in an isolated pre-GATE-LL-9 chain copy | PASS: 26/26, zero failed or blocked |
| Focused `ll-memory` suite | PASS: 307/307 |
| Focused legacy daemon snapshot suite | PASS: 22/22 |
| Focused daemon lifecycle suite | PASS: 50 passed, 1 ignored |
| Focused router suite | PASS: 560+ tests |
| Focused STRIDE integration suite | PASS: 32/32 |

The in-place security-gate self-test intentionally blocks receipt-mint fixtures when a real
GATE-LL-9 receipt exists. The full 26-check run was therefore executed in an isolated `/tmp` copy
containing the valid receipt lineage only through GATE-LL-7. No live receipt was moved or replaced.

## Receipt and release state

`GATE-LL-9-0001-pass.json` predates source-tree binding. The current gate correctly returns
`SealRefused` with `tree_digest_status=missing`; its remaining verdict, artifact hash, cross-family
classification, and fable-chain checks still pass. This is the required state after changing a
previously reviewed tree, not a regression to work around.

Before deployment or a new seal:

1. Freeze the intended source tree and compute `scripts/security_tree_digest.py`.
2. Obtain a fresh independent cross-family security review of that exact digest.
3. Mint a successor GATE-LL-9 receipt carrying exactly one `reviewed_tree_sha256=<digest>` evidence
   item and the independently hashed verdict artifact.
4. Re-run `scripts/security-gate.sh --json`, the full gate stack, and deployment-specific smoke and
   soak checks.
5. Deploy/restart only through the operator-approved runbook; do not reuse the stale receipt.

## Residual risk

The authoritative residual list is [`risk-register.md`](risk-register.md). No Critical or High
finding is open. The material remaining items are:

- a breaking memory-chain format migration is required to include authority/confidence/TTL metadata
  in each capsule hash;
- same-owner processes share the UDS trust boundary;
- local receipt hashes are integrity links, not signatures rooted outside the repository;
- two historical test-isolation races remain low-severity harness debt;
- frozen Zellij dependencies retain documented unmaintained transitive crates and duplicate versions;
- one memory-store parent-open path still conflates missing and unreadable for diagnostics, while
  the subsequent write fails closed.
