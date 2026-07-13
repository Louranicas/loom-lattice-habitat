# LoomLattice Habitat

**A terminal-native, agent-first work environment — where agentic work is a
first-class, receipted primitive, not a scrollback you hope to reconstruct.**

LoomLattice Habitat (`lattice`) is a Rust workspace that turns a terminal
multiplexer workspace into an accountable operations floor for humans and AI
agents working side by side. Its core primitive is the **loom**: a unit of
agentic work that is created, seated into a pane, dispatched a task, watched
through receipted waits, scored, and eventually metabolized or retired. Around
that primitive it builds the full stack: an **11-bay** gold topology as the
floor plan, **LatticeGlass** (a glass-cockpit, ISA-18.2-informed per-bay
console), a lattice-wide **Sidebar/Navigator** rail, a same-UID authenticated
daemon and socket API, durable hash-chained memory, a capability-floor model
router, and an opt-in observability plane — with every side effect
permission-classed and every mutating action minting a hash-chain receipt.

> **Maturity: MVP hermetic gate chain SEALED.** All build phases P0–P8 are
> implemented and individually gated; the full gate chain
> (`GATE-LL-0 … GATE-LL-9 → GATE-LL-SEAL`) is minted and independently
> re-verifiable from the receipts in `gates/receipts/`. **20 workspace
> packages · 10,313 tests / 0 failures · ~201k lines of Rust ·
> `#![forbid(unsafe_code)]` everywhere · zero clippy warnings at pedantic.**
> Toolchain pinned (Rust 1.95.0, edition 2021). MIT licensed.

---

## Table of contents

- [Why LoomLattice](#why-loomlattice)
- [The first principle](#the-first-principle)
- [Four pioneer features](#four-pioneer-features)
- [What's in the box](#whats-in-the-box)
- [Capacity at a glance](#capacity-at-a-glance)
- [Install & build](#install--build)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Quality gates & provenance](#quality-gates--provenance)
- [Security posture](#security-posture)
- [Project status](#project-status)
- [License](#license)

---

## Why LoomLattice

The tools around terminal-based agent work each solve one slice of the problem:

| Tool class | Solves | Leaves open |
| --- | --- | --- |
| Terminal multiplexers (tmux, Zellij, screen) | panes, tabs, sessions, layouts | no notion of *work* — an agent's task has no identity, lifecycle, or audit trail |
| Agent CLI harnesses | prompting, tool loops | no workspace model — panes, attention, and human/agent seating are out of scope |
| CI / job runners | receipted execution | not interactive; not a place a human and an agent *inhabit together* |

LoomLattice makes these layers cooperate. The multiplexer's pane is still the
atom of *space*, but the **loom** is the atom of *work*: it has an identity, a
seat, a dispatch history, a score, and a receipt trail. The question "did this
actually happen?" is always answerable **from disk** — from a hash-chained
receipt with kernel-derived actor provenance — never from a chat transcript's
say-so.

It is **agent-first by construction**: one binary (`lattice`) drives the whole
stack with deterministic verbs, `--json` parity on read surfaces, and an
embedded agent guide (`lattice agent agent-guide`) compiled verbatim from
[`docs/agent-guide.md`](docs/agent-guide.md) so the shipped help can never
drift from the documentation. An agent dropped into any pane can master the
lattice in one read.

## The first principle

> **No actuation without a permit; no permit without a receipt; and a gap in
> knowledge is a state to display, never a green to fabricate.**

Three laws follow, enforced structurally rather than by convention:

1. **Single actuation gate.** Every send that can change the world passes
   through one choke point (`SendPermit`); the types that carry authority are
   `pub(crate)`, so an external caller cannot forge them — the exploit fails to
   *compile*, not just to pass a check.
2. **Receipts are provenance, not decoration.** Mutating actions mint
   `fable.receipt.v1` hash-chain receipts. Socket callers cannot choose their
   own actor string or timestamp — the daemon derives `uds:uid=…:pid=…` from
   kernel credentials (`SO_PEERCRED`) and stamps its own validated UTC time.
3. **Honest degradation.** Unknown health vocabulary classifies as *Degraded*,
   never healthy. A silent daemon renders `DAEMON DOWN` on the glass — and a
   restarted daemon *recovers* (staleness licenses the tracker to accept a
   reset sequence instead of latching down forever). A gate that cannot read
   its input errors; it never reports the reassuring color.

## Four pioneer features

1. **Looms as a first-class primitive** — a typed lifecycle for agentic work
   (create → seat → dispatch → wait → score → metabolize/retire), addressable
   from the CLI and socket API, with receipted waits so "the agent finished"
   is a fact on disk.

2. **A permission-classed actuation plane** — the comms stack (blackboard,
   dispatch queue, bridges with a circuit-breaker FSM, escalation ladder,
   consent seals) funnels every outward effect through the one `SendPermit`
   gate, with authority types sealed at the crate boundary.

3. **LatticeGlass + the Universal Spine** — an ISA-18.2-informed glass cockpit:
   quiet-dark by default (a healthy frame paints no attention color), per-bay
   mission consoles, and a 4-line Universal Spine (session identity, attention
   rollup, receipt-chain head, daemon state) rendered by native WASM
   multiplexer plugins with honest local staleness clocks.

4. **Tamper-evident durable memory** — an append-only, genesis-rooted,
   hash-chain-verified capsule store with exclusive-writer locking and an
   on-disk tip check (concurrent lost updates refuse honestly instead of
   silently dropping a writer's capsule), plus a markdown vault export whose
   audit re-renders every note byte-for-byte and flags body drift, orphan
   notes, and broken bidirectional links.

## What's in the box

**The loom engine** (`ll-loom`) — loom lifecycle, gating (fail-closed surface
probes for the loom registry), capsule decay, metabolization.

**The daemon** (`ll-daemon`, binary `lattice-daemon`) — the live substrate:
a same-UID authenticated Unix-socket control API (parent directories
descriptor-pinned and mode `0700`, sockets `0600`, symlink/live-listener
replacement refused); a bounded topic hub (pub/sub with sequence-numbered
frames); receipted waits with lost-wakeup-proof predicates; loopback-only
bounded health probes; bay authority loading; and a **pidfd-verified stop**
(PID files are descriptor-relative, no-follow, bounded, and strictly parsed;
the stop path pins the process with `pidfd_open` and verifies the listener
before signalling — closing PID-reuse and forged-pidfile kills).

**The CLI** (`ll-cli`, binary `lattice`) — the front door: `loom` / `pane` /
`bay` / `wait` / `dispatch` / `events` verbs over the socket API, profiles and
keymap (a single keymap SSOT with a validated, non-bypassable view), memory
and graph commands, daemon lifecycle, and the embedded agent guide. Honest
stubs: a verb that is not implemented at this phase says so — it never
fabricates success.

**The glass** (`ll-glass` + WASM plugins `glass-spine`, `lattice-navigator`) —
the render kit (color grammar, staleness annotation, budgets), per-bay glass
modules (command, dev, fleet, hermes, hints, pattern, review, warden), and two
native multiplexer plugins: the Universal Spine and the Sidebar rail (bays +
looms sections, filter chips, cursor drill), both with local staleness
tracking, daemon-restart recovery, and explicit topic-state banners.

**The comms plane** (`ll-comms`) — blackboard, dispatch queue with the
`SendPermit` sole actuation gate, service bridges behind a circuit-breaker
FSM, the escalation ladder, and consent seals with R-15/R-16 coverage
(judge-liveness fails closed).

**Durable memory** (`ll-memory`) — the `CapsuleStore` hash chain, fd-relative
`O_NOFOLLOW` I/O throughout (`fdio`), vault export/audit (`graph`), and recall.

**The model router** (`ll-router`) — a capability-floor model registry
(deterministic ranking; a floor refusal is typed and actionable), one adapter
trait with five provider implementations, `SecretHandle` (environment-variable
*names* only — secret material is never held, logged, or receipted), an
advisory-until-verified telemetry afferent (every consultation minted into a
bounded, Merkle-checkpointed receipt ledger; advice can re-rank only within
the already-qualifying set and honestly reports whether it changed anything),
and offline evals with an author≠runner discipline.

**Observability** (`ll-observe` + `ll-daemon::observe`) — **opt-in**
(`LATTICE_OBSERVE=1`), fail-closed at startup, default-off as the rollback
posture: a read-only observe socket with slot-reserved admission control, an
fd-pinned JSONL sink, closed metric label registries, and privacy filters
that refuse embedded filesystem paths (the full FHS root set), secret-shaped
strings, long hex runs, and sensitive env assignments. Measured tap cost:
~150–400 ns/op (hermetic A/B benchmark, informational).

**Ops substrates** (`ll-just`, `ll-runbook`, `ll-fabric`) — Justfile
*safe-proofing* (recipes are classified read-only/write/destructive by a
structural proof, with write-redirect detection on every clause — a recipe
can't smuggle a write through an "informational" line), a runbook FSM with
deterministic gate checks (duplicate step ids are a defect, not a shrug), and
the fabric pattern/pin inventory — all inputs read descriptor-relative with
size/entry/depth caps.

**The gate** (`ll-gate`, binary `ll-gate-scan`) — a deterministic STRIDE
scanner (30 checks: 5 named surfaces × 6 STRIDE categories) plus a secrets
scan, with report-level accounting of which named surfaces were actually
found (an absent surface can't silently scan as clean), backed by a
whole-tree integration assertion.

**Evolution & session restore** (`ll-evolution`) — the P8 layer: evolution
plumbing and session-restore, plus the final seal assembler.

**The ULTRAMAP lens** (`ll-ultramap`, CLI noun `lattice ultramap`) — an
additive, derived federation lens over the habitat's own surfaces: typed
anchors and edges in a `FederatedGraph`, `Versioned` surface extractors
(code / just / runbook / receipt / census), symbol `resolve` with an honest
per-source `Freshness` stamp (a stale surface is disclosed, never guessed
fresh), and a typed-multigraph `audit` (bidirectional reciprocity, dangling
edges, derived tombstones) minting its own additive receipt chain segment
(`GATE-ULTRAMAP` — post-MVP armed-only, never part of the MVP hermetic set).
Local-file by construction: the noun never touches the daemon socket.

Committed receipt authority is stricter than the live observer. Audit reads one pinned Git snapshot, refuses duplicate IDs/hashes and ambiguous heads, and recognizes `links[].kind = "supersedes"` only as an exact object-shaped, hash-covered, same-gate declaration from a current committed head. The declaration removes only its exact target from committed head candidacy; all receipts remain available for lineage verification. Mutable/live extraction never interprets supersession. GATE-LL-SPIKE keeps unsealed construction receipts under `gates/receipts/spike/inputs/`; only its validated `spike-chain.json` is direct receipt authority.

## Capacity at a glance

| Dimension | Measure |
| --- | --- |
| Workspace packages | **20** (15 library crates · 3 ops crates · 2 WASM plugins) |
| Tests | **10,313 passed / 0 failed** (10,283 host + 30 doctests, `cargo test --workspace`) |
| Rust source | ~201,000 lines |
| Unsafe code | **zero** — `#![forbid(unsafe_code)]` in every crate |
| Lint wall | `clippy::all` + selected pedantic set, `-D warnings`; `unwrap`/`expect` denied outside tests |
| Gate chain | 10 hermetic gates + seal (`GATE-LL-0…9 → GATE-LL-SEAL`), receipts independently re-verifiable |
| Bay topology | 11-bay gold layout (`layouts/gold-11.kdl`) |
| STRIDE coverage | 30 deterministic checks across 5 security surfaces |
| Plugin targets | `wasm32-wasip1` (Universal Spine + Sidebar) |
| Toolchain | Rust **1.95.0**, edition 2021, pinned via `rust-toolchain.toml` |

## Install & build

Requires Rust **1.95.0** (pinned by `rust-toolchain.toml`; rustup will select
it automatically). The build pins a repo-local target directory.

```bash
git clone https://github.com/Louranicas/loom-lattice-habitat.git
cd loom-lattice-habitat

# Host build: daemon + CLI + gate scanner
CARGO_TARGET_DIR=./target cargo build --release

# The binaries:
./target/release/lattice --help
./target/release/lattice-daemon --help
./target/release/ll-gate-scan --help

# WASM glass plugins (Universal Spine + Sidebar):
rustup target add wasm32-wasip1
CARGO_TARGET_DIR=./target cargo build --release --target wasm32-wasip1 \
  -p glass-spine -p lattice-navigator
```

With [`just`](https://github.com/casey/just):

```bash
just gate          # full quality gate: check → clippy -D → pedantic → test
just gate-stack    # the hermetic gate stack (mints/verifies gate receipts)
```

## Quick start

```bash
# 1. Start the daemon (same-UID Unix socket; directories and socket are
#    permission-hardened automatically):
./target/release/lattice-daemon &

# 2. Read the embedded agent guide — the one-read onboarding for humans
#    and agents alike (compiled verbatim from docs/agent-guide.md):
./target/release/lattice agent agent-guide

# 3. Drive the stack:
./target/release/lattice bay list
./target/release/lattice loom list
./target/release/lattice events subscribe --topics lattice://spine
./target/release/lattice agent explain loom

# 4. Optional: the observability plane (default OFF; opt in explicitly):
LATTICE_OBSERVE=1 ./target/release/lattice-daemon &
```

Every read surface has `--json` parity; every mutating verb is receipted; a
verb not implemented at the current phase says so honestly instead of
pretending.

## Architecture

```
crates/
├── ll-core            # ids, receipts, hashing, shared kernel (no I/O)
├── ll-protocol        # socket envelopes: strict decode, unknown-field reject, growth bounds
├── ll-loom            # the loom primitive: lifecycle, gating, decay, metabolize
├── ll-agent           # agent assimilation: authority precedence, actuation split, autolock
├── ll-comms           # blackboard · dispatch + SendPermit · bridges + breaker FSM · ladder · consent
├── ll-daemon          # lattice-daemon: UDS API, topic hub, waits, probes, bays, observe plane
├── ll-glass           # renderkit + per-bay glass modules (ISA-18.2 glass cockpit)
├── ll-navigator       # sidebar model: sections, chips, drill, topic wire format
├── ll-observe         # observation schema, privacy filters, metric label registries
├── ll-cli             # lattice: the agent-first front door (keymap SSOT, profiles, memory, graph)
├── ll-gate            # GATE-LL-9: deterministic STRIDE + secrets scanner
├── ll-memory          # CapsuleStore hash chain, fd-relative I/O, vault export + audits
├── ll-router          # capability-floor model registry, adapters, advisory afferent, evals
├── ll-evolution       # evolution + session-restore + seal assembly (P8)
├── ll-just            # Justfile safe-proofing (structural read-only/write/destructive proof)
├── ll-runbook         # runbook FSM + deterministic gate checks
├── ll-fabric          # pattern/pin inventory (bounded, fd-relative reads)
├── glass-spine        # WASM plugin: the 4-line Universal Spine
├── lattice-navigator  # WASM plugin: the Sidebar rail
└── ll-ultramap        # ULTRAMAP derived federation lens: anchors/edges, extractors, resolve + audit
```

Boundary laws are compile-enforced: `ll-core` does no I/O; the navigator
crates never depend on `ll-glass` (glyphs, not colors); authority-bearing
types don't cross their crate boundary.

## Quality gates & provenance

Every phase of this codebase was built under a mandatory 4-stage gate — `cargo
check` → `clippy --all-targets -D warnings` → pedantic → `cargo test` — with
zero tolerance at every stage, and sealed by a **hermetic gate chain**: each
`GATE-LL-*` run mints a `fable.receipt.v1` receipt hash-chained to its
predecessor, and `scripts/fable_chain.py` re-verifies the whole chain
byte-exactly from disk. The chain, the per-gate status files, and the as-built
design records (`DESIGN_P0.md` … `DESIGN_P8.md`, plus `DESIGN_ULTRAMAP_P0.md`
for the additive ULTRAMAP lens, which mints its own `GATE-ULTRAMAP` receipt
segment outside the MVP hermetic set) live in-repo, so the build's history is
auditable without trusting anyone's summary of it.

Independent adversarial review is part of the ritual, not an afterthought:
every phase was judged by a reviewer from a *different model family* than the
builder, and those reviews repeatedly caught real vulnerabilities that
same-family review missed (each catch and its remediation is recorded in the
design docs and the [risk register](docs/risk-register.md)).

## Security posture

The full control summary lives in
[`docs/security-hardening-2026-07-10.md`](docs/security-hardening-2026-07-10.md);
open and accepted residuals are tracked in
[`docs/risk-register.md`](docs/risk-register.md). Highlights:

- **Trust boundary:** a single-owner Linux account. Sockets authenticate the
  peer's UID via `SO_PEERCRED`; directories are descriptor-pinned `0700`,
  sockets `0600`.
- **Filesystem inputs** (manifests, runbooks, patterns, stores, vault notes)
  use descriptor-relative `O_NOFOLLOW` reads or atomic same-directory writes,
  with regular-file checks, size/entry/depth caps, and adversarial symlink
  tests — the TOCTOU class is closed structurally, not per-call-site.
- **Resource exhaustion:** explicit byte limits and I/O deadlines on framing,
  per-connection request caps, slot-reserved admission control, and long-lived
  receipt ledgers that refuse at capacity rather than growing without bound.
- **Secrets:** the router holds environment-variable *names*, never values;
  the observability privacy filter refuses secret-shaped strings, long hex
  runs, sensitive env assignments, and embedded filesystem paths.
- **Review provenance:** `GATE-LL-9` verdicts are bound to a bounded,
  no-follow digest of the source tree (`reviewed_tree_sha256`), so a verdict
  can't silently drift from the code it judged.

## Project status

- **Done:** all nine build phases (P0–P8) implemented, gated, and sealed;
  the MVP hermetic gate chain is complete and re-verifiable; a full-stack
  bug-hunt campaign (39 findings) is closed with fixes shipped and
  regression-pinned.
- **Attended lanes** (require a live, human-supervised environment; tracked
  in-repo): long-run soak and burn-in of the 11-bay layout, the live
  operability eval lane, and reception drills.
- **Open, deliberate decisions** are tracked in the
  [risk register](docs/risk-register.md) rather than hidden (e.g. RISK-005:
  widening the capsule hash's field coverage is a breaking chain-format
  migration and waits for an explicit ratification).

## License

MIT — see [`LICENSE`](LICENSE).
