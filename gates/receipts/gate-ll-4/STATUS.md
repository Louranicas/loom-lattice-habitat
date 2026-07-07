# GATE-LL-4 — P4 Comms Plane — SEALED (hermetic-GREEN) · S1009363 · 2026-07-07

**Verdict: PASS.** Chain receipt `GATE-LL-4-0001-pass.json` (`fable.receipt.v1`),
hash-chained `genesis → 4534022d (G2) → 4574ec16 (G3) → 671d37db (G4)`. This is a
real seal receipt (GATE-LL-4 is a hermetic gate), not a status-only marker.

> **Hash-method note (honest):** the P2/P3 receipts' `hash_self` algorithm was
> undocumented and not reproducible from content, and no in-repo validator pins it.
> GATE-LL-4 preserves the real chain **lineage** (`hash_prev` = G3's `hash_self`)
> but computes `hash_self` by a **documented, mechanically-reproducible** method
> recorded in the receipt's `hash_method` field — an honest improvement, not a
> mimicked unverifiable hash. Verified reproducible at mint time.

## What sealed

P4 Comms Plane, 7 tasks + R2 supply-chain rung, one HEAD-pinned build workflow
(`wf_563a4eed-348`, 13 agents, zero-fix assemble) under the full organ-triad ritual:
**CONDUCT** (contract seq 3038) → **BUILD** → **RE-GATE** (main-loop independent) →
**PULSE** (`wf_451a18b6-d9a`, helm lane FULL GREEN, route.decision seq 3039) →
**JUDGE** (3 in-workflow + live cross-family SHO) → **SEAL**, fail-closed.

- **Tests:** 4635 passed / 0 failed / 3 ignored (P3 baseline 3862 → +773).
- **Gate:** check / clippy `--all-targets` -D / pedantic / test / gate-stack all exit 0;
  R2 deny rung 14/0 Goodhart-proven.
- **HEAD pinned** `c47f4f1` throughout; 0 rogue commits; 0 arming-writes.

## Fail-closed, proven load-bearing a THIRD campaign

The live cross-family SHO (headless `pi` 0.80.3, GPT-family) **withheld the seal
three times** — FAIL/58 → FAIL/63 → FAIL/66 → **PASS/70** — catching **3 HIGH the
same-family judges scored LOW or missed**, all one class (**caller-supplied
authority**): a forgeable arming lease, a forgeable `BayEnvelopeSource` resolver, and
a forgeable `EvolutionApplyBundle`. Each FAIL drove a real remediation, independently
re-gated (4607 → 4621 → 4621 → 4635) and re-judged. The terminating fix made
`admit()` accept **only** the authoritative store + identifier strings — after which
the SHO's full public-surface sweep found **no remaining path** to a privileged
`Decision` without store resolution. The P2/P3 lesson compounded.

## Carryovers (non-blocking, risk register)

- Advisory lane red on pre-existing `crossbeam-epoch` + 3 unmaintained crates via
  `zellij` transitive deps — **not** this diff; surfaced *because* the advisory rung
  was wired (progress). Live-lane only; hermetic gate green.
- OPEN-MED read-side installer symlink race (P2 carryover, Phase-2 `openat`).
- GATE-LL-1 live lane still OPEN-BLOCKED (attended burn-in = Luke door).

## Luke @ 0.A doors after P4

1. Push standalone both remotes (`c47f4f1` + this seal commit; P0–P3 push precedent).
2. Workspace commit (CLAUDE.local.md / state / hooks).
3. A3 attended GATE-LL-1 live-lane burn-in (still open from P2).
4. `cargo-deny` advisory findings → dependency bump or documented risk acceptance.

Verdicts: `state/loomlattice/sho-p4-{verdict,reverdict,reverdict2,reverdict3}.md`.
Ledger: `state/loomlattice/campaign-ledger.md`. As-built: `DESIGN_P4.md`.
