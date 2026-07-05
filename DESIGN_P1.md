# DESIGN_P1 — P1 Glass-First (read-only spine + dashboards) · LL-GENESIS-20260705

> P1 ARCHITECT contract document (single writer this phase). Authorities: spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P1 task graph, L108–117), framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §6/§7 (Sidebar F1) + §11.2/§12,
> `../loom-lattice/specs/TAB_TOPOLOGY_AND_GLASS.md`, `../loom-lattice/specs/NAVIGATION_CONTROL.md`,
> gates SSOT `../loom-lattice/gates/gate-map.toml` (GATE-LL-1 row), `DESIGN_P0.md` (crate DAG + census law),
> spike truths sealed at `934304a` (`gates/receipts/spike/`).
> Phase gate: **GATE-LL-1** (split lane — hermetic + live). Entry pre-condition: **GATE-LL-SPIKE sealed** ✓
> (PASS-DOWNGRADED, receipts a–d present + chain-validated at `934304a`).

---

## 0 · Spike substrate truths (sealed — BIND every design decision below)

| Truth | Receipt | P1 consequence |
|---|---|---|
| **(a)** Mouse events arrive **only with an attached client**; NEW plugin panes instantiate only on client attach | `capability-a-mouse` (pass, 1436 events *attended*) | Every live-session acceptance is deferred to **ONE attended bring-up step** (§5). Hermetic lane proves everything via fixtures; no fiber drives a zellij session. |
| **(b)** Plugin-initiated focus/tab-switch **NOT honored** by the substrate (4 attempts, no TabUpdate; downgrade AUTHORIZED) | `capability-b-focus-tab-switch` (blocked) | ALL navigator/glass drill actions use the **keyboard-fallback grammar** (§4). No module may call `switch_tab_to`/`focus_*` host actions expecting effect; drill = render the chord hint. |
| **(c)** Plugin→daemon command channel WORKS (`run_command` round-trip ok) | `capability-c-daemon-channel` (pass) | WASM plugins reach the daemon via `run_command`-class channel; daemon pushes frames via zellij pipe. HTTP inside plugins stays banned. |
| **(d)** Tab-bar badge injection WORKS | `capability-d-tab-bar-badge` (pass) | Tab-bar attention badges (spec §6) are viable; P1 only *reserves* the feed shape (badges land P3/T3.3). |

## 1 · Topic-name registry (lattice:// — the one-helper-one-JSON lattice)

**Law (S1008517 anti-storm, spec `TAB_TOPOLOGY_AND_GLASS.md` §4):** each glass/navigator module consumes
**exactly one** daemon topic; the daemon aggregates ALL upstream fan-in (probes, files, KV reads) behind that
topic. Modules never shell out and never fan out HTTP themselves. One topic = one JSON frame shape, versioned
`{topic, sequence, age_ms, payload}` riding the `ll-protocol` `Event` wire shape (consume, do not fork).

Naming convention: `lattice://<domain>[/<feed>]`. Registry minted at P1 (single writer: T1.1 fiber owns the
registry table in `ll-daemon`; other fibers CONSUME names from this table — additions require a DESIGN amendment):

| Topic | Producer (daemon source) | Sole consumer | Cadence | Minted by |
|---|---|---|---|---|
| `lattice://spine` | probes + receipt-chain head + attention counts + session identity (4-line frame) | `glass-spine` WASM | 2s push | T1.1 |
| `lattice://navigator` | bays rollup + seats lattice-wide (BAYS/LOOMS sections, counts, attention classes) | `lattice-navigator` WASM | 2s push | T1.1 (shape from T1.6) |
| `lattice://command/fleet_vitals` | service dot row + breaker triple + worst-3 latencies | Command Glass `fleet_vitals` | 5s | T1.4 |
| `lattice://command/dispatch_queue` | depth, oldest age, last 5 dispatches (⏳/✓ seal state stub at P1) | Command Glass `dispatch_queue` | 2s | T1.4 |
| `lattice://command/campaigns` | campaigns/leases (KV **read-only**), arming-key states (violet), fiber head | Command Glass `campaigns` | 10s | T1.4 |
| `lattice://command/attention_inbox` | top-5 attention items (P1: derived from probe/staleness classes only) | Command Glass `attention_inbox` | 2s | T1.4 |
| `lattice://command/token_burn` | per-wing spend sparkline (honest-degraded when no source) | Command Glass `token_burn` | 30s | T1.4 |
| `lattice://dev/repo_state` | repo · branch · dirty ± ahead/behind both remotes | Dev Glass `repo_state` | 5s | T1.4 |
| `lattice://dev/gate` | 4-stage gate receipts + last receipt id + age | Dev Glass `gate` | on event | T1.4 |
| `lattice://dev/build_stream` | bacon/cargo summary + error count + build-time sparkline | Dev Glass `build_stream` | on event | T1.4 |
| `lattice://dev/diff_pulse` | files touched, +/− lines, test-count delta | Dev Glass `diff_pulse` | 10s | T1.4 |
| `lattice://dev/loom_seats` | looms seated in bay (P1: empty-honest until P2 engine) | Dev Glass `loom_seats` | 2s | T1.4 |
| `lattice://fleet/seats` | per-seat rows: name · state glyph · task · wait · heartbeat age | Fleet Glass `seats` | 2s | T1.4 |
| `lattice://fleet/wing_tasks` | assigned/queued/done + oldest blocked age | Fleet Glass `wing_tasks` | 5s | T1.4 |
| `lattice://fleet/outputs_digest` | last meaningful output line per seat (readback-sourced) | Fleet Glass `outputs_digest` | 5s | T1.4 |
| `lattice://fleet/seat_models` | actuator model/provider + cost rate (honest-degraded stub) | Fleet Glass `seat_models` | 30s | T1.4 |
| `lattice://mirror/stellar-bee` | **read-only** afferent mirror of the parent habitat session (T1.7) — feeds the GATE-LL-1 signal-density floor | daemon-internal (density gauge) + Spine `SESSION` line | 5s | T1.7 |
| *(reserved, NOT minted at P1)* `lattice://reception` | R-11/NA-1 afferent topic | — | — | P3/T3.6 |
| *(reserved, NOT minted at P1)* `lattice://fleet/badges` | tab-bar badge feed (spike truth d proves the path) | tab-bar | — | P3/T3.3 |

**Honest-probes law (binds every producer row):** dead/absent service ⇒ frame carries
`state:"degraded"|"down"` + last-good `age_ms` — NEVER fabricated green; stale (age > 3× cadence) never renders
green; ME health = `/api/health`; RM = **TSV not JSON**; probe transport = the daemon's path-map-aware prober
(T1.1), never `curl -sf`. `campaigns` reads KV **read-never-write** (build law: never write atuin kv).

## 2 · Per-task contracts T1.1–T1.8

Common law for every fiber: `#![forbid(unsafe_code)]` · no `unwrap`/`expect` outside tests · **≥50 MEANINGFUL
tests per implemented module** · doc comments on public items · gate on `${PIPESTATUS[0]}` · G6 clean-room
(NEVER open Herdr source — framework §3b/§7 spec + quoted public docs are the ONLY Herdr; Zellij MIT +
own-repo exemplars incl. `../habitat-zellij` MAY be read) · consume `ll-core` receipts + `ll-protocol`
envelope/Event — **do not fork or re-declare wire types** · every fiber re-gated by the main loop with
`--all-targets` before phase seal · remove the crate's `PHASE-LANDS.md` in the same commit that lands its
real implementation.

| Task | Contract (module surface to build) | validation_cmd (spine) | Acceptance (spine v2, verbatim) |
|---|---|---|---|
| **T1.1** | `ll-daemon` skeleton — `src/{socket.rs` (UDS `lattice.sock`, **0600**, `ll-protocol` envelope server), `hub.rs` (topic hub — one-helper-one-JSON aggregation, latest-wins coalescing + `dropped_frames` counter), `topics.rs` (**the §1 registry table as code** + frame types), `probes.rs` (READ-ONLY path-map-aware service health; ME `/api/health`; RM TSV; honest-degraded), `publisher.rs` (Zellij pipe publisher behind the `TerminalSubstrate` trait), `degrade.rs` (daemon-down behavior + file-snapshot cache; KV strictly read-only)`}` | `cargo test -p ll-daemon topics 2>&1 \| tail -3` | "topics push; probes honest-degraded on dead service (never fabricated green)" |
| **T1.2** | `ll-glass` framework — `src/{contract.rs` (`module.toml` loader; **mandatory ISA-18.2 alarm table** — unregistered alarm = test failure), `renderkit.rs` (+submodules: Universal Spine 4-line renderer, ≤9 actionable rows, braille sparklines `▁▂▄▂`, fixed color grammar dim-white/cyan/amber/red/violet/grey, **3-sample hysteresis**, staleness glyphs `⟨stale⟩`, alarm-budget collapse → top-3 + `+N suppressed (receipted)`), `fixtures.rs` (healthy/degraded/stale/flood harness)`}` — render pure: state → frame, no IO | `cargo test -p ll-glass renderkit 2>&1 \| tail -3` | "healthy fixture renders quiet-dark; stale never renders green; unregistered alarm fails test" |
| **T1.3** | `glass-spine` Universal Spine WASM module — `src/main.rs` bin target gains `register_plugin!` (zellij-tile **0.43.1 pinned**, `wasm32-wasip1`); subscribes Timer/Key/RunCommandResult (habitat-plugin precedent — truth (b): never assumes focus/tab-switch); consumes **one** topic `lattice://spine`; renders via `ll-glass` render kit; no HTTP, no shell-out | `cargo build -p glass-spine --target wasm32-wasip1 2>&1 \| tail -2` | "loads in burn-in session; renders 4-line spine from live topic" *(live half → §5 attended bring-up)* |
| **T1.4** | Command + Dev + Fleet Glass v1 — `crates/ll-glass/src/modules/{command,dev,fleet}/*.rs` per spec §5 tables (single-host stance, DESIGN_P0 §2: modules compile INSIDE `ll-glass`, **no new packages minted**); one §1 topic per module; per-module `module.toml` + alarm defs; fixture corpora healthy/degraded/stale/flood + snapshot render tests per module | `cargo test -p ll-glass fixtures 2>&1 \| tail -3` | "snapshot renders match; flood auto-collapses to top-3 + suppressed-receipt" |
| **T1.5** | `layouts/gold-11.kdl` (11 bays; skeleton = **side + 3-pane + glass** per framework §7 amendment; glass rail slot ~42 cols; side ~24 cols collapsible) + `docs/runbooks/burn-in-bring-up.md` (the §5 attended script — humans drive zellij, fibers never do) + `docs/runbooks/degradation-drill.md` + `scripts/burnin-assert.sh` (dump-screen assertions, explicit exit-code branching, no `set -e`) | `zellij --session ll-burnin --layout layouts/gold-11.kdl` + scripted dump-screen assertions *(ATTENDED — runbook-encoded, not fiber-run)* | "11 tabs, glass rail live in >=3 bays; daemon-kill drill passes" *(live half → §5)* |
| **T1.6** | Lattice Navigator/Sidebar (F1, closes GAP-2) — `crates/ll-navigator/src/` render-model crate: `{sections.rs` (BAYS: 11 bays, aggregate-attention dot **rollup law = max of member priorities**, context line, counts in headers; LOOMS: `glyph name state·actuator`, states ⛔✋◐▶✓?), `chips.rs` (filter `all\|⛔\|✋\|◐\|▶`), `drill.rs` (**truth (b): drill = render keyboard chord hint from §4 — NEVER a programmatic tab-switch**), `topic.rs` (the `lattice://navigator` frame shape)`}` + `crates/lattice-navigator/src/main.rs` WASM plugin for the `side` slot (tile 0.43.1; j/k + Enter + second-key row actions r/s/R/a; `Alt+b` collapse is a HOST keybind, not plugin-initiated). G6: herdr.dev public UI + framework §7 are the complete Herdr inputs; zellij `strider`/`session-manager` MAY be read (§3a) | `cargo build -p lattice-navigator --target wasm32-wasip1 && cargo test -p ll-navigator sidebar 2>&1 \| tail -3` | "renders in burn-in 'side' slot; rollup law property-tested; healthy=quiet-dark; framework section-12 done-signal Sidebar requirement satisfied" *(live half → §5)* |
| **T1.7** | NA stub (R-12/NA-2, amends G4 burn-in) — **`crates/ll-daemon/src/mirror.rs` ONLY** (single new module file wired by one `mod mirror;` line): read-only mirror of the parent `stellar-bee` session's observable stream into `lattice://mirror/stellar-bee`; **zero control path back** (type-level: the mirror module has no handle to `publisher`/actions — read-side APIs only); signal-density gauge (events/min over sliding window) + **GATE-LL-1 density floor**: gate evaluation REFUSES below floor (an empty session cannot pass); mints `signal-density-floor` receipt via `ll-core` chain | `cargo test -p ll-daemon mirror_density 2>&1 \| tail -3` | "mirror is read-only (zero control path back to stellar-bee); GATE-LL-1 refuses below the density floor; signal-density-floor receipt minted" |
| **T1.8** | NA stub (R-20/NA-11, amends T1.2 render kit) — **`crates/ll-glass/src/fleeting.rs` ONLY** (single new module file wired by one `mod fleeting;` line): per-module fleeting-transition counters — sub-hysteresis transients **counted, never rendered** (the ISA-18.2 chattering-alarm log); rate alarm fires on chattering fixture; counters surface only in the module footer + fixture receipt | `cargo test -p ll-glass fleeting 2>&1 \| tail -3` | "sub-threshold transients counted, never rendered; rate alarm fires on chattering fixture; fleeting-counter fixture receipt (GATE-LL-1)" |

**Crate-DAG law (DESIGN_P0 §1, binding — fibers must not invert):** `ll-daemon` may depend on
`ll-core`/`ll-protocol` (+ render-model crates only if genuinely needed — prefer not); `ll-glass`/`ll-navigator`
depend at most on `ll-core`/`ll-protocol`; WASM pkgs (`glass-spine`, `lattice-navigator`) depend ONLY on their
render-model crate (`ll-glass` / `ll-navigator`) + zellij-tile. No crate depends on `ll-daemon` except
`ll-cli`→client (later phase). Cycles = GATE-LL-0 defect (census gate stays green through P1).

## 3 · Fiber ownership map — 4 dependency batches, DISJOINT write paths (single-writer law)

Batches run strictly in order (one bg build at a time, §11.2 ritual); fibers WITHIN a batch are parallel and
path-disjoint. No fiber touches root `Cargo.toml`, `gates/`, or another fiber's paths. `justfile` additions
(e.g. burn-in helpers) are requested from the conductor via ledger note — never edited by a P1 fiber.

| Batch | Fiber (task) | OWNS (exclusive write paths) | Depends on | Explicitly NOT theirs |
|---|---|---|---|---|
| **B1** | **T1.1 daemon** | `crates/ll-daemon/**` **only** (excl. the future `src/mirror.rs` — reserved for T1.7) | P0 (`ll-core`, `ll-protocol`) | render code, WASM pkgs, layouts |
| **B1** | **T1.2 glass-kit** | `crates/ll-glass/**` **only** (excl. future `src/fleeting.rs` [T1.8] and `src/modules/**` [T1.4] — reserved) | P0 | daemon, topics registry, WASM pkgs |
| **B2** | **T1.3 spine-wasm** | `crates/glass-spine/**` **only** | B1 (T1.1 topic + T1.2 kit) | ll-glass internals, layouts |
| **B2** | **T1.8 fleeting** | `crates/ll-glass/src/fleeting.rs` **only** + its one `mod fleeting;` wiring line + `fleeting`-named fixture/test files under `crates/ll-glass/` | B1 (T1.2) | any other ll-glass file’s content, modules/ subdir |
| **B3** | **T1.4 bay-modules** | `crates/ll-glass/src/modules/**` (new subdir, ALONE) + its one `mod modules;` wiring line + per-module `module.toml`/fixture corpora under `crates/ll-glass/modules-fixtures/**` | B2 (kit stable incl. fleeting counters) | renderkit/contract/fleeting files, navigator |
| **B3** | **T1.6 navigator** | `crates/ll-navigator/**` + `crates/lattice-navigator/**` (BOTH, ALONE) | B2 (T1.3 proves the WASM pattern; T1.1 topic) | ll-glass, ll-daemon, layouts |
| **B4** | **T1.5 layouts+runbooks** | `layouts/**` + `docs/runbooks/**` + `scripts/**` (burn-in assert + drill scripts) | B3 (all render surfaces exist) | ANY crate code |
| **B4** | **T1.7 mirror** | `crates/ll-daemon/src/mirror.rs` **only** + its one `mod mirror;` wiring line + `mirror_density`-named test files under `crates/ll-daemon/` | B1 (T1.1 hub/topics API frozen after B1) | any other ll-daemon file's content, publisher/actions APIs (read-side only — the zero-control-path law) |

Cross-fiber contracts: T1.1 freezes the §1 registry + hub read-API at B1 seal — T1.7 codes against it without
touching it. T1.2 freezes the render-kit public API at B1 seal — T1.3/T1.4/T1.8 consume it. "One wiring line"
fibers (T1.7, T1.8) may add exactly one `mod` declaration to the owning crate's `lib.rs`; if that collides,
the conductor serializes the batch (it cannot — B2/B4 pairs touch different crates' lib.rs).

## 4 · Keyboard-fallback navigation grammar (spike truth (b) — BINDING for all P1 drill/navigation)

Programmatic focus/tab-switch from plugins is **not honored** by the substrate (receipt `GATE-LL-SPIKE-b`,
downgrade AUTHORIZED). Therefore every navigator/glass "go there" affordance resolves to **rendering the chord**
the human (or a dispatch-side keystroke at P4+) executes — host keybinds from `NAVIGATION_CONTROL.md` §2:

| Intent (P1 surface) | Fallback chord (host keybind, `lattice-gold`) | Rendered as (in-module hint) |
|---|---|---|
| Go to bay 1..9 | `Alt+1`..`Alt+9` | `→ Alt+4` on the BAYS row / drill target |
| Go to bay 10 / 11 | `Alt+0` / `Alt+-` | `→ Alt+0` · `→ Alt+-` |
| Last-bay toggle | `` Alt+` `` | shown in Spine line 4 hint area when a drill was offered |
| Jump to slot in current bay | `Alt+g` then `l`/`t`/`b`/`g` | `→ Alt+g t` (e.g. drill to top-right monitor pane) |
| Command Palette (fuzzy: bays/looms/receipts) | `Alt+Space` | `⌥Space palette` footer hint |
| Sidebar collapse/expand | `Alt+b` (HOST keybind — plugin never self-moves) | section header hint |
| Zoom / float toggle | `Alt+z` / `Alt+f` | contextual `?` overlay only |
| Navigator row cursor | `j`/`k` (plugin-local Key events — allowed; input ≠ focus-change) | cursor highlight |
| Navigator drill (row Enter/click) | renders the target's bay chord (`→ Alt+n [Alt+g s]`) — **never** emits a switch action | inline, amber if attention-bearing |
| Navigator row actions (second key) | `r` read · `s` send · `R` reseat · `a` ack — P1 renders as **disabled stubs** (engine lands P2/P3); key table reserved now | dim until P2 |
| Filter chips | `f` cycles `all→⛔→✋→◐→▶` (plugin-local) | chip row highlight |
| Contextual key overlay | `?` in any Glass/float | overlay in place |

Laws: directional-only pane focus (`Alt+←↑↓→`/`Alt+hjkl`) — `focus-next-pane` remains a banned anti-pattern
(ll-gate scanner); `action_then_return` semantics; mouse paths (click row = move cursor, wheel = scroll) are
rendered-state-only under truth (b) and only function with an attached client under truth (a) — the keyboard
grammar is the acceptance path, mouse is progressive enhancement verified at the attended bring-up.

## 5 · APPENDIX — ATTENDED BRING-UP skeleton (the ONE live session · GATE-LL-1 live lane)

Truth (a) defers all live acceptance to a single attended session. The T1.5 fiber writes these steps into
`docs/runbooks/burn-in-bring-up.md`; **no fiber and no conductor drives zellij** — Luke (or an attended
operator) executes; `scripts/burnin-assert.sh` mechanizes the dump-screen checks; receipts are minted from the
assertion outputs. `stellar-bee` is UNTOUCHED throughout (mirror is read-only by type).

GATE-LL-1 live criteria to prove (gate-map SSOT row, verbatim targets):

1. **Bring-up** — `zellij --session ll-burnin --layout layouts/gold-11.kdl` with an ATTACHED client
   (truth (a): plugin panes instantiate only on attach). Assert: 11 tabs present; skeleton side+3-pane+glass.
   → evidence: `dump-screen` per tab via `burnin-assert.sh`.
2. **Universal Spine live** — `glass-spine` renders the 4-line spine from `lattice://spine` in ≥1 bay;
   data ages tick (no frozen frame). → live half of T1.3 acceptance.
3. **≥3 bay glasses live** — Command + Dev + Fleet Glass modules render from their §1 topics in ≥3 bays;
   healthy = quiet-dark (Spine + dim headers only). → live half of T1.4/T1.5 acceptance.
4. **Sidebar live in `side` slot** — `lattice-navigator` renders BAYS(11)+LOOMS sections; `j/k` + `f` chips
   respond; drill on a row renders the correct §4 chord hint; operator executes the chord and lands on the
   target bay (the keyboard-fallback path IS the acceptance). → live half of T1.6; framework §12
   done-signal Sidebar requirement.
5. **T1.7 signal-density floor** — with the mirror ON: `lattice://mirror/stellar-bee` carries real parent-session
   signal; density gauge ≥ floor; GATE-LL-1 evaluation proceeds. Negative control: mirror OFF (or empty
   session) ⇒ GATE-LL-1 evaluation **REFUSES** (assert non-zero exit + refusal reason). Assert zero control
   path: no writes/actions toward `stellar-bee` observed (read-only API surface + process audit).
   → mints `signal-density-floor` receipt.
6. **Degradation drill** — kill `lattice-daemon` (the ll-daemon bin, NEVER habitat services): all glass values
   grey + `⟨stale Ns⟩`, Spine line 4 `DAEMON DOWN` red, modules keep last frame; restart daemon → recovery;
   stale NEVER rendered green at any point. → T1.5 drill; mints burn-in drill receipt.
7. **Mouse progressive-enhancement check** (truth (a) attended-only): click row = cursor move, wheel = scroll,
   in the navigator + one glass module; failures here do NOT block the gate (keyboard grammar is the
   acceptance path) but ARE recorded honestly in the receipt.
8. **Receipts + seal** — mint `GATE-LL-1` gate receipt (lattice.receipt.v1, chain-linked) + burn-in drill
   receipt + signal-density-floor receipt + fleeting-counter fixture receipt; `lattice receipt verify --chain`
   (or the P1-era `ll-core` harness equivalent) exit 0; WFE2 milestone mirror = habitat-profile,
   honest-degraded off-habitat. Seal per framework §11.2 (fail-closed: no seal on COLLAPSE/Crit-High/stale judge).

Runbook must also record: session teardown, receipt filing paths under `gates/receipts/gate-ll-1/`, and the
honest-degraded wording for any live criterion attempted off-habitat.

## 6 · Gate-map check (additive-extension mandate — resolved: NO EXTENSION NEEDED)

Checked `../loom-lattice/gates/gate-map.toml` GATE-LL-1 row (2026-07-06): it already carries the full
hermetic/live split — `lane = "split"`, 4 hermetic criteria (T1.2 staleness/hysteresis/alarm-budget ·
T1.4 fixture corpora + flood collapse · T1.3 wasm build · R-20/NA-11 fleeting counters) and 3 live criteria
(burn-in Spine + ≥3 glasses · R-12/NA-2 signal-density floor · daemon-kill drill), plus required receipts.
Nothing lacks; per the "extend ONLY if lacking" mandate, the SSOT is untouched (it also lives in the
`loom-lattice/` authority tree, whose single owner is the gates-SSOT writer — not this repo).

## 7 · Honesty ledger (P1 design)

- This document is DESIGN ONLY — no code, no tests written this pass (**tests: 0** raw).
- Filter-chip key `f`, in-navigator action keys as disabled-stubs, topic domain names
  (`command/dev/fleet/mirror`), and exact module filenames (`mirror.rs`, `fleeting.rs`, `modules/`) are
  ARCHITECT decisions within spec envelope — spec fixes the module names/feeds and `lattice://fleet/seats`
  precedent but not every topic string; flagged for conductor review at B1 routing.
- `token_burn`, `seat_models`, `loom_seats`, dispatch-seal states have no live P1 source — their producers
  ship **honest-degraded** frames (empty/`degraded`, never fabricated) until P2/P4 land the engines.
- KV reads for `campaigns` are read-never-write; no atuin kv writes, no devenv/service touches, no network,
  no zellij sessions driven, in this pass or by any P1 fiber design herein.
