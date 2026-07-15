# P1-C SEAL RECORD — FG-2 committed-snapshot cache (C0–C3) — S1009378-B, 2026-07-15

> Cross-family adversarial SHO on the committed P1-C tree. Partner of `P1A-SEAL-RECORD` / `P1B-SEAL-RECORD-S1009378B.md`.
> Back to: `ai_docs/ULTRAMAP_P1BC_PLAN_S1009378B.md` · `meta-plans/PLAN_ultramap-p1bc_S1009378B.md` · `CLAUDE.local.md` §10 / MEMORY.md.

## Verdict: PASS — P1-C sealed. Both cross-family probes SOUND; one mechanical guard added; every forge wave triple-judged.

**Sealed tree:** llh `8689385` (branch `docs/habitat-graph-coverage-20260711`). Freeze COHERENT throughout. Gate at seal: `ll-ultramap --all-targets` check/clippy -D/pedantic/test/doc = 0/0/0/0/0 · lib **2718/0** · kill_test 51/1-ignored (resolve --json parity held) · freshness_seed 31/0 · doctests 13/0 · ll-cli downstream 0/0/0.

## The four waves (each: forge build → 3 outside judges → main-loop re-gate `--all-targets` → freeze COHERENT → explicit-path commit)

| Wave | Module(s) | Commit | Tests | Judges |
|---|---|---|---|---|
| C0 | generation.rs + eligibility.rs | `61ecd5b` | 58+50 | tester 90 · claim-verifier 0.98 · **security FAIL(HIGH) OVERTURNED** |
| C1 | budget.rs | `7e931e2` | 67 | tester 92 · security 96 · claim-verifier 0.92 — all PASS |
| C2 | store.rs | `1f79817` | 66 | tester 92 · claim-verifier 0.98 · **security FAIL(HIGH) → coherence contract** |
| C3 | witness.rs + MapCache + F5a | `a80c47c` | 51+50+13 | tester 96 · security 92 · claim-verifier 0.90 — all PASS |
| seal | witness injectivity guard | `8689385` | +1 | cross-family SHO |

## The two security FAILs — both verified against source, neither a code bug

- **C0 (Dangling worktree-sensitive HIGH) — OVERTURNED.** The judge cited pre-RB-2 behavior; `stamp_missing_derivation_source` uses `read_blob_at_head` (committed) post-RB-2. Dangling is committed-pure *in committed mode*. The judge's valid underlying concern (cross-mode coherence) was carried to C2/C3.
- **C2 (stale all-clear serve HIGH) — VERIFIED CORRECT, dispositioned as the COHERENCE CONTRACT.** Confirmed against resolve.rs: `resolve_symbol` ALWAYS reads the working tree (`open_read_capability` → repo root; `stamp_freshness` reads live, resolve.rs:534/725), so FreshAtHead/Dangling/Tombstoned are committed-pure ONLY for a committed-snapshot / clean-pinned worktree. **This is BY PHASE DESIGN** (framework §C-2: P1 cache coherence is committed-snapshot; FF-1 worktree-change floor is P2; Live tokens are P-Live). Remediation: the committed-mode-only coherence contract documented on store.rs + eligibility.rs; **C3 built NON-WIRED** (0 production call sites, security-judge-confirmed across 6 lenses).

## Cross-family SHO (Grok/xAI, seat reasoning-pre-probed live) — decomposed 2-probe battery on `a80c47c`

- **Probe A — D-WITNESS soundness: SOUND.** Byte-match ⇒ not value-stale (serde deterministic + injective on the fully-serialized result types); the witness checks the STORE's fidelity via an independent re-derive through the frozen `resolve_symbol` (grader-not-graded — it does NOT grade resolve_symbol itself); no error folds into a verdict; Divergent drops by the cached result's anchors. Steelman fails: a systematic false-green needs non-injective `Serialize`, absent here.
- **Probe B — MapCache decorator: SOUND.** No stale serve at a fixed committed-snapshot context; fail-open cache never alters the returned value or fails the resolve; non-wired+docs is the adequate P1 safeguard (a runtime clean-worktree guard is P2/FF-1 machinery, not a P1 hole); `served_from_cache` is advisory telemetry, never authority.

## Disclosed residuals — recorded for honesty

1. **(probe A) witness serde-injectivity dependency** — the byte-compare is sound only while result types stay fully-serialized (a future `#[serde(skip)]` on a meaningful field could false-green). Verified **0 skip attributes** on ResolveResult/Anchor/Resolution/Freshness at C3; **mechanically pinned** by `witness_byte_compare_stays_injective_over_meaningful_result_fields` (`8689385`), which fails CI if the freshness/symbol/count axes ever go serde-invisible.
2. **(probe B) ambient coherence identity** — the (symbol, HEAD) key assumes the graph is a pure function of HEAD (true in committed mode) and an honest store; identity is caller-discipline-based, not type-enforced. Adequate for the NON-WIRED P1 contract; enforcement is FF-1(P2)/P-Live.
3. **(C1 security LOW, forward-note) Bounded(n>0) staleness** — once a repo-aware `distance()` activates `Bounded`, commit-count ≠ semantic distance; needs a semantic-distance refinement before `Bounded` is ever activated. Dead at P0 (distance yields only Same/Incomparable).
4. **(C2 security MEDIUM) ledger permanent-freeze at cap** — plan-faithful fail-closed (degrade-to-always-refresh is coherent); risk-register: size ledger_capacity generously / consider a rolling-window-of-refusals (deliberate LLBUG-038 tuning, Luke/C-later).
5. **(C3 security LOW) F5a `served_from_cache` always-serialized** — shifts the frame digest/format; harmless (no persisted v1 frames; FrameMeta reader ignores it; kill_test parity held).

## Status
**P1-C COMPLETE + SEALED.** Combined with P1-A (extractor reroute, sealed) + P1-B (emit frame + seal), the full P1 deliverable is built. **16 unpushed llh commits on `docs/habitat-graph-coverage-20260711` — push = Luke @ 0.A door.** The cache is a P0/P1-built, **NON-WIRED** committed-snapshot capability; wiring it into any live resolve path is an **FF-1(P2)/P-Live/Luke door** (do not wire without worktree-change invalidation or a clean-worktree precondition). No deploy/restart/arming occurred.
