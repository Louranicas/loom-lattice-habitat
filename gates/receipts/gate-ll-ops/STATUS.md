# GATE-LL-OPS — P5 Ops Substrates — SEALED (hermetic-GREEN) · S1009364 · 2026-07-07

**Verdict: PASS.** Chain receipt `GATE-LL-OPS-0001-pass.json` (`fable.receipt.v1`),
hash-chained `genesis → 4534022d (G2) → 4574ec16 (G3) → 671d37db (G4) → 748d6956 (G-OPS)`.
Real seal receipt (GATE-LL-OPS is a hermetic gate), not a status-only marker; `hash_self`
computed by the documented, mechanically-reproducible GATE-LL-4 method (verified reproducible
at mint).

## What sealed

P5 Ops Substrates — the three ops crates (`ll-just` classify-before-execute, `ll-runbook`
FSM + GATE-RB, `ll-fabric` provenance) + loom gating + T5.5 wiring — under the full
organ-triad ritual **CONDUCT → BUILD → RE-GATE → PULSE → JUDGE → SEAL**, fail-closed:

- **CONDUCT** route.decision seq 3040 · **BUILD** original P5 workflow + 2 JUDGE-driven
  forge-debugger remediations (a08ededc, a831cfe1) · **RE-GATE** main-loop independent
  (5647 → 5679 → 5688) · **PULSE** ARCHISTRATOR helm-lane FULL GREEN 5/5 (seq 3040/3041) ·
  **JUDGE** 5 dual-family SHO rounds · **SEAL** this receipt.
- **Tests:** 5688 passed / 0 failed / 3 ignored (P4 baseline 4635 → **+1053**).
- **Gate:** check / clippy `--all-targets` -D / pedantic / test / both wasm32-wasip1 all exit 0,
  PIPESTATUS-gated.
- **HEAD pinned** `8e438f5` throughout; 0 rogue commits; 0 arming-writes.

## T5.1–T5.5 seal criteria

- **T5.1 ll-just** — six-class classify-BEFORE-execute; unknown=FAIL-CLOSED; **0 unknown-mutating
  misfiles** on the vendored 149-recipe fixture; safety granted ONLY by positive structural proof
  (no name-suffix, no denylist). `lattice just run --receipt` refuses mutating/armed/unknown; argv
  spawn, never `sh -c`.
- **T5.2 ll-runbook** — 8-field FSM + indexer + **GATE-RB-01..05** + 4 seed runbooks; armed steps
  unreachable from default recipes. Live `lattice runbook validate`: 3 seeds all-GREEN;
  `daemon-restart` RB-05 **honestly RED** (`abort.safe_stop=false`, UDS bind non-atomic, tested
  `seed_runbooks.rs:145`) — proving RB-05 is load-bearing, not a rubber-stamp.
- **T5.3 loom gating** — run-from-plan structurally impossible; arc-gate armed+contract+receipt.
- **T5.4 ll-fabric** — content-hash pinning + dry-run + provenance receipt; live `lattice fabric
  patterns` = 2 patterns both PINNED.
- **T5.5 wiring** — all four front-door nouns live (`just`/`runbook`/`fabric`/`status`); receipt on
  every front-door live path.

## Fail-closed, proven load-bearing a FOURTH phase

The dual-family JUDGE tier **withheld the seal across 5 rounds**. In round 4 the two families caught
**different HIGHs**: the cross-family (headless `pi`, GPT) found **H2-residual** (`just --list=deploy`
attached-value certifying safe); the same-family (forge-security) found **N1** (the `-json` sibling
fallback auto-running an Unknown body — `topology-json: rm -rf` inheriting a safe sibling's class).
The same-family adjudicated the cross-family finding *down* (read-only) while raising a *more severe*
one — decorrelation, not redundancy. remediation-4 removed the `-json` fallback entirely (a name may
never grant a run path the body was denied) and rejected all unmodeled attached-value `just` shapes;
round 5 returned **PASS/92 (same-family) + PASS/94 (cross-family)**, no open Crit/High.

## Carryovers (non-blocking, risk register)

- **LOW** `lattice fabric run <ghost>` preview returns success before the `require_pattern` check
  (`cmd/fabric.rs:266`) — no model call / receipt / privilege bypass.
- **LOW** `split_top_level` does not split a raw `\n`/`\r` — NOT reachable (real `just --dump` emits
  one array element per physical line; `literal_lines` never inserts `\n`). Optional hardening.
- **Accepted-risk** `cargo {build,test,nextest}` classify auto-runnable (can run `build.rs`/test code)
  — the habitat's own quality-gate trust model, within the recipe author's existing trust surface.
- **GATE-LL-OPS live lane** (habitat root justfile live classify; registry probe; status vs live
  probes) — honest-degraded off-habitat; hermetic core is GREEN and sealed here.
