# Runbook: Burn-in Bring-Up — GATE-LL-1 Live Lane

> Owner: T1.5 fiber (`layouts/**` + `docs/runbooks/**` + `scripts/**`, `DESIGN_P1.md` §3 B4 batch).
> Authorities: `DESIGN_P1.md` §5 ("APPENDIX — ATTENDED BRING-UP skeleton"), spike substrate truths
> `DESIGN_P1.md` §0 (sealed `934304a`), `../loom-lattice/gates/gate-map.toml` `GATE-LL-1` row
> (`live_criteria`), `../loom-lattice/specs/NAVIGATION_CONTROL.md` §2 (keyboard-fallback grammar),
> `layouts/gold-11.kdl` (the layout this runbook brings up).
>
> **LL-GENESIS BUILD LAW, restated for whoever executes this document:** no fiber and no conductor
> drives a zellij session. This runbook is written to be *read and executed by an attended human
> operator* (Luke, or another attended operator) — nothing in this file was run against a live
> zellij session by the fiber that authored it. Every command below was chosen from the zellij
> `0.44.3` CLI's own `--help` output and this repo's already-committed source (never from Herdr —
> G6 clean-room; zellij itself is MIT, G6-open).

---

## 0 · Honest current-state ledger (read this before running anything)

This section exists because a runbook that pretends a step will "just work" when the underlying
machinery isn't wired yet is worse than no runbook at all (`shortcut-over-ground-truth` scar). As of
this fiber's own commit, the crate DAG looks like this:

| Piece | State | What that means for this runbook |
|---|---|---|
| `layouts/gold-11.kdl` | **Built by this fiber.** 11 tabs, `side`+3-pane+`glass` skeleton, KDL-parse-validated (`scripts/kdl-validate/`, offline, zero zellij). | Step 1 (bring-up) is fully executable today. |
| `glass-spine` / `lattice-navigator` WASM plugins | **Built (T1.3/T1.6), `wasm32-wasip1` binaries present** at `target/wasm32-wasip1/release/{glass-spine,lattice-navigator}.wasm`. | Both plugins WILL load on attach (spike truth (a): only with an attached client) and WILL render — see next row for *what* they render. |
| `ll-daemon` **process** (a runnable `lattice-daemon` binary that binds `lattice.sock`, aggregates probes, and pushes `lattice://*` frames over a Zellij pipe) | **Does NOT exist yet.** `crates/ll-daemon/Cargo.toml` declares no `[[bin]]` target — `ll-daemon` is a library crate only at P1 (`socket.rs`/`hub.rs`/`topics.rs`/`probes.rs`/`publisher.rs`/`degrade.rs`/`mirror.rs` are all real, hermetically tested Rust — none of it runs as a process today). `crates/ll-cli`'s `lattice` binary only wires `bay validate` (P0 scope); no `lattice daemon start`/`lattice up` subcommand exists yet. | **No topic frame is ever pushed to any pane in this bring-up.** `glass-spine` and `lattice-navigator` will render their own honest "never received a frame" state (confirmed against the committed source below) from the moment they load, and will stay in that state for the entire session — not because anything is broken, but because nothing is publishing yet. |
| `glass-spine`'s "never received" render | **Confirmed in source** (`crates/glass-spine/src/tracker.rs` tests `new_tracker_has_never_received_a_frame`, `never_received_render_produces_a_daemon_down_banner`): line 1 shows `session_label = "no signal yet"`, line 4 renders the literal text `DAEMON DOWN`. | This is the exact string to `grep` for in Step 2 below. |
| `lattice-navigator`'s "never received" render | **Confirmed in source** (`crates/lattice-navigator/src/tracker.rs` `never_received_is_stale_at_any_tick`; `crates/lattice-navigator/src/text.rs` `render_navigator_lines`): a tracker that has never received a frame reports `is_stale(_) == true` at every tick, and the renderer appends a literal `⟨stale Ns⟩` line. | This is the exact string to `grep` for in Step 4 below. |
| The other 9 bay-specific Glass modules (Command/Dev/Fleet/Hermes/Warden/Signal/Review/Pattern) T1.4 built | **Real, hermetically tested render-model code** (`crates/ll-glass/src/modules/{command,dev,fleet}/*.rs`, plus fixture corpora) — but **no WASM host binary exists for them** at P1 (`DESIGN_P0.md` §2 "single-host stance": the P1 census is exactly 2 WASM packages, `glass-spine` + `lattice-navigator`; minting a third is out of scope for every P1 fiber, including this one). | GATE-LL-1 live criterion 3 ("≥3 bay glasses live") is **not achievable with the current crate topology** — every bay's `glass` slot below loads `glass-spine` (bay-agnostic Universal Spine), which is the one glass surface that *can* go live today. This is recorded as an open finding for the conductor, not silently worked around. |

**Net effect:** today's bring-up proves the *skeleton* (11 tabs, 5-slot anatomy, both WASM plugins
load and render their own honest degraded state) and proves the *rendering law* ("stale/down never
renders green" — trivially true here because nothing has ever been anything else). It does **not**
yet prove a live green-eligible topic flowing end-to-end, because the process that would produce one
does not exist yet. Steps 2–6 below are written to be **correct and complete for the state that
exists today** (record the honest-degraded outcome) **and** to graduate cleanly, unedited in spirit,
once a `lattice-daemon` process + `lattice up`/`lattice daemon start` CLI wiring lands (a note is left
at each such step for that future state).

---

## 1 · Preconditions

```bash
# from the repo root
cd /home/louranicas/claude-code-workspace/loom-lattice-habitat

# Build the two WASM plugins referenced by layouts/gold-11.kdl (release profile —
# smaller/faster than debug; both build offline, no network fetch required).
RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target \
  cargo build -p glass-spine -p lattice-navigator --target wasm32-wasip1 --release

# Confirm both artifacts exist at the exact paths layouts/gold-11.kdl's `file:` locations name:
ls -la target/wasm32-wasip1/release/glass-spine.wasm target/wasm32-wasip1/release/lattice-navigator.wasm

# Offline, zero-zellij-session structural validation of the layout file itself
# (T1.5's own "KDL validated by parse" acceptance leg — see scripts/kdl-validate/):
RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target \
  cargo run --manifest-path scripts/kdl-validate/Cargo.toml --offline --quiet -- \
    layouts/gold-11.kdl --expect-tabs 11 \
    --expect-tab-name orchestrator --expect-tab-name watcher --expect-tab-name workspace-1 \
    --expect-tab-name workspace-2 --expect-tab-name fleet-alpha --expect-tab-name fleet-beta \
    --expect-tab-name fleet-gamma --expect-tab-name social-research --expect-tab-name hermes \
    --expect-tab-name zen --expect-tab-name fabric \
    --require-plugin glass-spine.wasm --require-plugin lattice-navigator.wasm --require-template
# expect: "PASS: layouts/gold-11.kdl is valid KDL and matches every supplied expectation", exit 0
```

Session-name discipline (mirrors `scripts/spike-capabilities.sh`'s own guard, which this runbook's
mechanized half — `scripts/burnin-drill.sh` — re-implements): the session created below is named
**`ll-burnin`**. Never run any of these steps against `stellar-bee` (the live gold habitat session)
or any other pre-existing session — `stellar-bee` stays untouched throughout (the T1.7 mirror is
read-only by type; nothing in this runbook writes to it either).

---

## 2 · Bring-up (GATE-LL-1 live criterion 1)

```bash
zellij --session ll-burnin --new-session-with-layout layouts/gold-11.kdl
```

> **RCA-corrected incantation (P2/A1, `docs/rca/burn-in-crash-rca.md` F1).** The previous form
> (`--session ll-burnin --layout …`) does NOT create a session on this build: with `ll-burnin`
> absent it no-ops ("Session not found", exit 0); with `ll-burnin` present it *appends* the 11
> tabs into the existing session as never-instantiated plugin panes — the exact
> attach-time mass-instantiation shape behind the S1009359 crash class (RCA F3). The
> `--new-session-with-layout` form creates the session *attached*, so plugins instantiate
> progressively — proven stable across every RCA cycle. If an old `ll-burnin` session already
> exists, kill and delete it first (`zellij kill-session ll-burnin && zellij delete-session
> ll-burnin --force`) rather than layering tabs into it.

This is the T1.5 bring-up (`DESIGN_P1.md` §2 row; the spine `validation_cmd`'s `--layout` spelling
is superseded by the RCA above). Run it directly in your own terminal — that terminal attaching IS
the "attended client" spike truth (a) requires for plugin panes to instantiate at all. You should see 11 tabs (`orchestrator`, `watcher`, `workspace-1`,
`workspace-2`, `fleet-alpha`, `fleet-beta`, `fleet-gamma`, `social-research`, `hermes`, `zen`,
`fabric`), each with the `side` / left-seat / `topright` monitor / `botright` shell / `glass` rail
five-slot anatomy.

**Mechanized assertion (run from a second terminal, or a shell pane inside the session):**

```bash
zellij --session ll-burnin action list-tabs --json | jq 'length'
# expect: 11
zellij --session ll-burnin action list-tabs --json | jq -r '.[].name'
# expect the 11 bay ids above, in order
```

`scripts/burnin-drill.sh --live` mechanizes this exact pair of checks (see §7 below).

---

## 3 · Universal Spine live (GATE-LL-1 live criterion 2 / T1.3 live acceptance)

```bash
zellij --session ll-burnin action go-to-tab 1   # orchestrator
zellij --session ll-burnin action list-panes --json --tab | \
  jq '[.[] | select(.tab_index==0 and (.name=="glass" or (.pane_x // 0) > 0))]'
# find the glass pane's id (format plugin_<id>), then:
zellij --session ll-burnin action dump-screen --pane-id <PLUGIN_ID_FROM_ABOVE> --path /tmp/ll-burnin-spine-tab1.txt
grep -c . /tmp/ll-burnin-spine-tab1.txt
# expect: 4 (the Universal Spine is exactly 4 lines, never more — TAB_TOPOLOGY_AND_GLASS.md §2)
```

**Today's honest outcome:** the dumped 4 lines will show `session_label` rendered as `no signal yet`
on line 1 and the literal text `DAEMON DOWN` on line 4 (pinned against the committed
`glass-spine`/`ll-glass` render-kit source — see §0 table). Re-run the `dump-screen` after waiting a
few seconds and confirm the rendered content is unchanged in *meaning* (still `DAEMON DOWN`) even
though the plugin's own internal tick counter is advancing (it re-renders every `Timer` event
regardless of whether a frame arrived) — this is "data ages tick" satisfied in its degraded form:
the absence of data is itself aging honestly, never silently frozen into a stale "looks fine" state.

**Future state (once a `lattice-daemon` process exists and is started before this step):** re-run the
same two commands; line 1 should show a real session label and line 4 should show a receipt-chain
head / gate verdict instead of `DAEMON DOWN`, and repeated dumps a few seconds apart should show the
`age_ms`-derived hint advancing in step with the daemon's actual cadence (2000ms per the `lattice://
spine` topic registry row).

---

## 4 · Bay glasses live (GATE-LL-1 live criterion 3 / T1.4-T1.5 live acceptance)

**Honest finding (recorded, not worked around — out of this fiber's `layouts/`+`docs/`+`scripts/`
lease):** at the current crate topology there is exactly one Glass WASM plugin binary
(`glass-spine`), so every bay's `glass` rail necessarily loads the *same* bay-agnostic Universal
Spine — there is no second/third bay-specific Glass module WASM host to point a different bay's
`glass` slot at. The nine other Glass module families T1.4 built (Command/Dev/Fleet/Hermes/Warden/
Signal/Review/Pattern) are real and hermetically snapshot-tested
(`cargo test -p ll-glass fixtures`), but have no WASM binary wired at P1 (`DESIGN_P0.md` §2
"single-host stance"). **"≥3 bay glasses live" cannot be demonstrated with the artifacts that exist
today; this is flagged to the conductor as an open item for a future phase (minting the bay-module
host binary), not silently faked here.**

What *is* demonstrable today: confirm the Universal Spine renders identically (4 lines,
`DAEMON DOWN` on line 4) in at least 3 different bays, proving the same plugin loads correctly and
independently per-tab (no cross-tab state bleed):

```bash
for tab in 1 3 5; do   # orchestrator, workspace-1, fleet-alpha
  zellij --session ll-burnin action go-to-tab "$tab"
  # locate that tab's glass pane id via list-panes --json --tab as in §3, then:
  zellij --session ll-burnin action dump-screen --pane-id <ID> --path "/tmp/ll-burnin-spine-tab${tab}.txt"
done
grep -l "DAEMON DOWN" /tmp/ll-burnin-spine-tab*.txt | wc -l
# expect: 3 (today) — once a real daemon runs, expect the same command to instead find real spine
# content in all 3 (no "DAEMON DOWN" anywhere), which is the version of this check that actually
# satisfies "≥3 bay glasses live" once the bay-module host binary exists.
```

---

## 5 · Sidebar live in `side` slot (GATE-LL-1 live criterion 4 / T1.6 live acceptance)

```bash
zellij --session ll-burnin action go-to-tab 1
# locate the tab's `side` pane id (name == "side") via list-panes --json --tab, then:
zellij --session ll-burnin action dump-screen --pane-id <SIDE_PANE_ID> --path /tmp/ll-burnin-side-tab1.txt
grep -c "⟨stale" /tmp/ll-burnin-side-tab1.txt
# expect: 1 (today — the Sidebar has never received a lattice://navigator frame, so it honestly
# reports itself stale at every tick, per lattice-navigator's own tracker tests)
```

**`j`/`k` + filter-chip + drill check (works today, independent of any daemon):** these are
plugin-local key handlers (`DESIGN_P1.md` §4: "input ≠ focus-change") — they do not require any live
topic data to respond, only the plugin having loaded:

```bash
zellij --session ll-burnin action focus-pane-id <SIDE_PANE_ID>   # if not already focused
zellij --session ll-burnin action write-chars "j"                # move cursor down one row
zellij --session ll-burnin action write-chars "f"                 # cycle filter chip
zellij --session ll-burnin action write-chars ""$'\r'             # Enter — render a drill chord hint
zellij --session ll-burnin action dump-screen --pane-id <SIDE_PANE_ID> --path /tmp/ll-burnin-side-drill.txt
grep -E "Alt\+|palette" /tmp/ll-burnin-side-drill.txt
```

Per spike truth (b) (`DESIGN_P1.md` §4, `NAVIGATION_CONTROL.md` §2): the drill line is **rendered
text only** — a chord hint like `→ Alt+4`, never a programmatic tab switch. **The acceptance path is
the operator manually pressing that exact chord** (e.g. `Alt+4`) and confirming it lands on the
hinted bay. Record which chord was rendered and whether pressing it landed correctly; that manual
confirmation, not any automated check, is what "framework §12 done-signal Sidebar requirement
satisfied" means in practice.

---

## 6 · T1.7 signal-density floor (GATE-LL-1 live criterion 5)

**Honest finding:** `crates/ll-daemon/src/mirror.rs` (T1.7) is real, hermetically tested library code
(`cargo test -p ll-daemon mirror_density`) — `MirrorSignal`/`DensityFloor`/`evaluate_density_floor`/
`build_report`/`mint_signal_density_floor_receipt` all exist and are exercised against
`FixtureMirrorSource` fixtures. **There is no live `MirrorSource` implementation reading the real
`stellar-bee` session's observable stream, and no CLI subcommand wired to run this evaluation against
live data and print PASS/REFUSE.** This live criterion is therefore not yet drivable as a literal
command in this bring-up; it is proven hermetically (fixture-based) today, not live. When that
wiring lands, this section should read:

```bash
# FUTURE — not runnable today, no such subcommand exists yet:
lattice gate ll-1 density --mirror-session stellar-bee
# expect (with the mirror ON, real signal flowing): exit 0, "GATE-LL-1 density: PASS (N events/min >= floor)"
# negative control (mirror OFF or an empty session): expect non-zero exit + a refusal reason printed,
# AND a process-level audit (e.g. `strace`/`ltrace` on the daemon, or a review of `mirror.rs`'s own
# type signature — SessionMirror<S: MirrorSource> has no field or method that could write back to
# stellar-bee) confirming zero control-path writes toward stellar-bee.
```

---

## 7 · Degradation drill (GATE-LL-1 live criterion 6)

See the dedicated runbook: `docs/runbooks/degradation-drill.md`. Mechanized via
`scripts/burnin-drill.sh` (this fiber's own script — see §9).

---

## 8 · Mouse progressive-enhancement check (GATE-LL-1 live criterion 7, attended-only, non-blocking)

Per spike truth (a): mouse events only arrive with an attached client, so this check can only be
performed by the human physically at the terminal:

1. Click a row in the `side` Sidebar pane — confirm the cursor highlight moves to the clicked row
   (no focus change to another pane).
2. Scroll the mouse wheel over the `glass` rail — confirm the pane scrolls (if content exceeds the
   viewport) without changing focus.

Record PASS/FAIL/NOT-OBSERVED honestly in the burn-in drill receipt (§9) — per `DESIGN_P1.md` §5
item 7, a failure here does **not** block the gate (the keyboard grammar is the acceptance path);
it is recorded, never silently dropped.

---

## 9 · Receipts + seal (GATE-LL-1 live criterion 8)

Receipts land under `gates/receipts/gate-ll-1/` (mirroring the existing `gates/receipts/gate-ll-0/`
and `gates/receipts/spike/` layout already committed in this repo). This runbook's own mechanized
half, `scripts/burnin-drill.sh --live`, writes:

```
gates/receipts/gate-ll-1/burnin-bring-up.<UTC-TIMESTAMP>.json     # §2-§5 assertion outcomes
gates/receipts/gate-ll-1/degradation-drill.<UTC-TIMESTAMP>.json   # §7 / degradation-drill.md outcomes
```

Neither `scripts/kdl-validate` nor `scripts/burnin-drill.sh` mint the actual chain-linked
`lattice.receipt.v1` GATE-LL-1 gate receipt itself, the signal-density-floor receipt, or the
fleeting-counter fixture receipt — those are `ll-core`/`ll-daemon`/`ll-glass` receipt-writer
concerns (T0.3/T1.7/T1.8's own crates), outside this fiber's `layouts/`+`docs/`+`scripts/` lease.
The conductor mints the GATE-LL-1 gate receipt (chain-linked, per framework §11.2 step 5) from the
evidence these two JSON files + the manual mouse-check record above provide, **fail-closed**: no
seal on a COLLAPSE / Crit-High security verdict / stale judge (framework §11.2), and — per this
runbook's own §0/§4/§6 honest findings — no seal claiming "≥3 bay glasses live" or "T1.7 density
floor evaluated live" until the still-missing daemon-process + CLI wiring lands and those sections
are re-run for real.

---

## 10 · Off-habitat / degraded wording

If this runbook is ever executed on a host without `zellij` on `PATH`, without the two WASM
artifacts built, or without the `stellar-bee` session present at all: every live criterion above must
be recorded as `HONEST-DEGRADED (off-habitat)` in the receipt JSON — never silently skipped, never
fabricated as PASS. `scripts/burnin-drill.sh --live` refuses to proceed past its own preflight checks
(zellij on PATH, both wasm artifacts present, `ll-burnin` not colliding with a forbidden session
name) rather than emit a fabricated result.

---

## 11 · Teardown

```bash
zellij --session ll-burnin action quit   # or, from inside the session: Ctrl+q
zellij kill-session ll-burnin
zellij list-sessions -s | grep -qx ll-burnin && echo "STILL PRESENT — investigate" || echo "torn down cleanly"
```

`stellar-bee` (or whatever the live gold session is currently named) is never touched by any command
in this runbook — confirm with `zellij list-sessions` before and after that its own PID/uptime is
unchanged.
