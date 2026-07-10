# GATE-LL-6 (MEMORY) + GATE-LL-7 (MODEL) — P7 Memory + Router + LLM-Operability — SEALED (hermetic-GREEN) · S1009366 · 2026-07-08

**Verdict: PASS.** Two chain receipts minted linearly off the P6 tip:
`GATE-LL-6-0001-pass.json` (`hash_self 7b979aee…`, `hash_prev 0866cda9…` = G-NAV) →
`GATE-LL-7-0001-pass.json` (`hash_self c42a598b…`, `hash_prev 7b979aee…` = G-6).
Both `fable.receipt.v1`; `hash_self` computed by the documented, mechanically-reproducible
GATE-LL-4/OPS/NAV method (verified at mint: P6 `0866cda9` reproduced exactly ⇒ method valid;
recompute == stored for both new receipts ⇒ chain intact).

## What sealed

P7 Memory + Router + LLM-Operability — recall/graph metabolism + a capability-floored model router —
under the full organ-triad ritual **CONDUCT → BUILD → RE-GATE → PULSE → JUDGE → SEAL**, fail-closed:

- **CONDUCT** `claude-agent-orchestrator` RATIFY D1–D7 + amendments A1–A4 (W-shared composition-root
  pre-wave; Clock→ll-cli edge; T7.3/T7.6 file-split; ll-router += ll-core writer). Lease `lease.ll.p7`
  claimed, HEAD pinned `8e438f5`. Spine seq 3043.
- **BUILD** forge `wf_78dd298e-8aa` (12 agents, 0 errors, ~130m): W-shared → {T7.1 ∥ T7.2} →
  {T7.3 ∥ T7.4 ∥ T7.6} → T7.5 → assemble-gate + forge-tester audit. Completion pass wired the
  TopCommand nouns + `metabolize` verb. **+942 tests.**
- **RE-GATE** main-loop independent ×4 (7225 → 7251 → 7269 → **7273**); check / clippy
  `--workspace --all-targets` -D / pedantic / test all exit 0, PIPESTATUS-gated.
- **PULSE** ARCHISTRATOR `wf_687a461f-687` FULL GREEN (width 5, 5/5 lanes, 2/2 outside judges,
  chimera clear; WFE2 #58–62; hopf 5; LCM honest-degraded).
- **JUDGE** live cross-family SHO (headless pi 0.80.3, `openai-codex` = GPT-family):
  **FAIL/86/BLOCK → PASS/88 → PASS/86 → PASS/92/SEAL-OK** across 3 remediation rounds.
- **SEAL** the two receipts + `DESIGN_P7.md`.

## T7.1–T7.6 seal criteria

- **GATE-LL-6 · T7.1 recall + graph** — `ll-memory/src/recall.rs` derived-never-authoritative
  inverted index; `remember` reads tip → `Capsule::chained` → `store.admit` (never bypasses admit,
  closes the naive-genesis `ChainMismatch`). `graph.rs` `export_vault` + `audit_staleness`/`audit_bidi`
  (`--fail-on-stale`/`--bidi`/`--source`/`--reconcile`), seeded stale reds / reconcile greens both
  binary-verified — this is the NA-1 metabolism gate.
- **GATE-LL-6 · P7-4 clock seam** — `ll-cli/src/clock.rs SystemClock: impl Clock`; injected into
  `lattice metabolize --re-audit`; fail-closed default judge; expiry test cannot pass with `clock=None`.
- **GATE-LL-6 · P7-5 AdvisoryFinding** — owned-data-only, no authority-write method; Advisory→
  Authoritative reachable ONLY via the judged `re_audit`.
- **GATE-LL-7 · T7.2 registry+adapter+route** — capability floor (top-20% ±10%, benchmark timestamp
  mandatory); ONE provider-adapter trait / 5 impls / injected transport (offline-testable); floor
  refusal is a typed `RouteRefusal`; route mints provenance via the ONE `ll_core::ReceiptChain` writer.
  **Secrets:** `SecretHandle`/`SecretValue` hold only the env-var NAME, redact Debug+Display, never in
  a receipt/log/error.
- **GATE-LL-7 · T7.3 evals** — offline harness over the real `EVAL_SPEC.md` (6 families, 4-dim rubric,
  author≠runner Grader-Not-Graded).
- **GATE-LL-7 · T7.4 operability pack** — `docs/agent-guide.md` (manual IS the fixture) + schema export
  + `--json` parity + next-action hints + `operability-eval.sh` (honest-degraded <2 families, refuses 0).
- **GATE-LL-7 · T7.5 cadence+parity** — cadence receipted; manual↔schema parity reds on seeded drift;
  newest-model-family slot mandatory.
- **GATE-LL-7 · T7.6 advisory afferent** — ORAC/RALPH counsel **never auto-actuates** (no actuation
  method / no SendPermit / no floor-override — compile_fail + exhaustive property test); every counsel
  receipted, habitat-profile gated, advisory-until-verified.

## Fail-closed, proven load-bearing a SIXTH phase

The live cross-family SHO caught a **HIGH FS-TOCTOU symlink-follow arbitrary-write** — the P6 scar
class re-instantiated in the brand-new P7 vault/store writers (`graph.rs::export_vault`,
`store.rs::{open,persist}`) — plus a **false-green in the NA-1 metabolism gate** (`graph audit`
returning benign on an existing-but-unreadable vault). Both were missed by the in-workflow
forge-tester AND the same-family build judge. Terminated **structurally**: a new
`ll-memory/src/fdio.rs` fd-relative primitive (`openat(O_DIRECTORY|O_NOFOLLOW)` on every component +
`O_EXCL` temp + `renameat` on the pinned dirfd; `read_file_no_follow`; `read_dir_names` via rustix
`Dir::read_from`); all vault/store I/O rerouted through pinned dirfds; the audit gate now branches on
`FdIoError::is_not_found()` so only true ENOENT is benign, every other errno (EACCES/ENOTDIR =
exists-but-unreadable) reds as `GraphError::Read`. r2 also fixed a dangerous test that ran a
best-effort `remove_dir_all(temp_dir())` (rm -rf /tmp) each run. Zero `unsafe` (safe rustix wrappers;
`#![forbid(unsafe_code)]` holds).

Score arc **86 → 88 → 86 → 92**; each remediation independently main-loop RE-GATED + RE-JUDGED. The
P2/P3/P4/P5/P6 fail-closed lesson compounded a sixth campaign.

## Honest residuals (documented, not seal-blocking)

- **LOW** `ll-memory/src/store.rs persist` (~:266–274) retains a symmetric missing-vs-unreadable
  conflation — but it is a WRITE path that fail-closes via `StoreError::Write` (not a gate false-green);
  diagnostic-classification debt → risk register.
- **2 pre-existing concurrency-race test flakes** in untouched files (`cmd/skill.rs` env-var,
  `profiles/store.rs` TMP_NAME_COUNTER) — pass single-threaded, not P7 regressions.
- **GATE-LL-7 live operability eval** — honest-degraded; runs post-seal vs ≥2 model families when the
  fleet is live (never fabricated).

## Luke @ 0.A doors (not builder-owned)

1. **Push `loom-lattice-habitat` standalone both remotes** — HEAD `8e438f5` + the P5+P6+P7 dirty tree
   (all uncommitted per HEAD-pin discipline). Standalone-repo-push-standalone-only.
2. **GATE-LL-7 live operability-eval lane** (attended, fleet-live) — closes the honest-degraded axis.
3. **store.rs:274 persist LOW** — diagnostic-classification hardening on the write path.
4. **P7 census `docs(graph)` commit** — after the P7 habitat-graph re-extract.

Anchors: campaign ledger `state/loomlattice/campaign-ledger.md` (S1009366 chronology) · verdicts
`state/loomlattice/sho-p7-{verdict,reverdict,reverdict2,reverdict3}.md` · as-built `DESIGN_P7.md` ·
GATE-LL-7 receipt STATUS pointer `gates/receipts/gate-ll-7/STATUS.md`.
