# DESIGN_P7 — Memory + Router + LLM-Operability (as-built) · S1009366 · 2026-07-08

> **GATE-LL-6 (MEMORY) + GATE-LL-7 (MODEL) SEALED hermetic-GREEN.** Chain
> `genesis → 4534022d(G2) → 4574ec16(G3) → 671d37db(G4) → 748d6956(G-OPS) → 0866cda9(G-NAV) → 7b979aee(G-6) → c42a598b(G-7)`.
> Workspace **7273 tests / 0 failed / 3 ignored** (+942 vs P6 6331). HEAD pinned `8e438f5` (0 rogue commits).
> Full organ-triad ritual, fail-closed proven load-bearing. As-built map of what P7 added.

## Scope (honest re-scope from SPEC §2)
P7 was weighted as a **greenfield build**, not a "completion": `ll-router` was ~5% present (one eval-spec
linter) and `ll-memory` had no recall. Six tasks (T7.1–T7.6) toward two folded gates.

## GATE-LL-6 — MEMORY (`ll-memory`, `ll-loom`, `ll-cli` edge)

| Surface | As-built |
|---|---|
| **Recall (T7.1)** | `ll-memory/src/recall.rs` — std-only inverted-token index over `CapsuleStore`, **derived, never persisted/authoritative**, rebuilt each call; ranked AND-match. `remember(text)` reads the chain tip → `Capsule::chained()` → `store.admit()` (closes the naive-genesis-on-non-empty-store `ChainMismatch` trap; never bypasses `admit`). |
| **Graph export/audit (T7.1, NA-1 metabolism gate)** | `ll-memory/src/graph.rs` — `export_vault` (vault markdown + bidi `[[wikilinks]]` + `source`=content_hash provenance); `audit_staleness` + `audit_bidi` (`graph audit --fail-on-stale`/`--bidi`/`--source`/`--reconcile`). Seeded stale **reds**, reconcile **greens** — both directions test-proven and binary-verified. |
| **Clock seam (P7-4)** | `ll-cli/src/clock.rs` `SystemClock: impl ll_loom::capsule_decay::Clock` — the CLI is the wall-clock edge (`ll-loom` stays IO-free). Injected into `lattice metabolize --re-audit`; fail-closed default judge (never fabricates a repass). Expiry test uses a controllable clock and **cannot pass with `clock=None`**. |
| **AdvisoryFinding (P7-5)** | `ll-loom/src/capsule_decay.rs` — `AdvisoryFinding` holds only owned data, **no authority-write method**, `reconcile_seed(&[Capsule])` non-mut; Advisory→Authoritative reachable ONLY via the judged `re_audit`. |
| **fd-relative I/O (SHO r1/r2/r3)** | **NEW `ll-memory/src/fdio.rs`** — `open_dir_chain` pins every path component via `openat(O_DIRECTORY\|O_NOFOLLOW)` (symlink ⇒ `UnsafeTarget`), `write_file_exclusive` (`O_EXCL` temp + `renameat`), `read_file_no_follow`, `read_dir_names` (rustix `Dir::read_from` on the pinned dirfd). All I/O in `export_vault`/`store.{open,persist}`/`audit_*` routes through pinned dirfds. `pub ensure_dir_no_symlink` closes the CLI `create_dir_all` residual. No `unsafe` (safe rustix wrappers; `#![forbid(unsafe_code)]` holds). |

## GATE-LL-7 — MODEL / ROUTER (`ll-router`, split-lane)

| Surface | As-built |
|---|---|
| **Registry + floor (T7.2)** | `ll-router/src/registry.rs` — model → task-family → capability floor (top-20% ±10% band, benchmark **timestamp** mandatory — timestampless entries invalid by construction). |
| **One provider-adapter trait (T7.2)** | `ll-router/src/adapter.rs` — a single trait, 5 impls (anthropic/openai/google/xai/local); transport is an injected seam (no live HTTP, offline-testable). **Secrets:** `SecretHandle`/`SecretValue` store only the env-var NAME, redact in Debug+Display (test-proven no `format!` leak); never in a receipt/log/error. |
| **Route + receipts (T7.2)** | `ll-router/src/route.rs` + `receipt.rs` — floor-refusal is a typed `RouteRefusal` + next-action hint; route mints a provenance receipt via the ONE `ll_core::ReceiptChain` writer. TIERWRIGHT counsel = injected `CounselSource` seam (re-ranks within floor-qualified only, never overrides the floor). |
| **Offline evals (T7.3)** | `ll-router/src/evals.rs` + `model-evals/*` — harness over the **real** `EVAL_SPEC.md` contract (6 families, 4-dim rubric, **author≠runner** Grader-Not-Graded); runnable offline, feeds registry with timestamps. |
| **Operability pack (T7.4)** | `docs/agent-guide.md` (the manual IS the fixture) + machine-readable schema export + `--json` parity + error next-action hints + `scripts/operability-eval.sh` (honest-degraded: <2 model families ⇒ flagged, none ⇒ refuses). **LIVE eval = post-seal `live_requirement`, never fabricated.** |
| **Advisory afferent (T7.6)** | `ll-router/src/advisory.rs` — ORAC/RALPH counsel; **never auto-actuates** (no actuation method / no SendPermit / no floor-override — compile_fail + exhaustive property test, no bypass); habitat-profile gated; every counsel receipted (advisory-until-verified). |
| **Cadence + parity (T7.5)** | `ll-router/src/operability_cadence.rs` — cadence schedule receipted; manual↔schema parity **reds on seeded drift**; newest-model-family slot mandatory. |
| **CLI wiring (completion pass)** | `lattice model\|memory\|graph` + `metabolize --re-audit` wired into `bin/lattice.rs` TopCommand; 20 bin-subprocess tests prove the real compiled binary end-to-end. |

## The ritual (fail-closed, load-bearing)
- **CONDUCT** — `claude-agent-orchestrator` RATIFY D1–D7 + amendments A1–A4 (W-shared composition-root pre-wave; Clock→ll-cli; T7.3/T7.6 file-split; ll-router+=ll-core). Spine seq 3043.
- **BUILD** — forge Workflow `wf_78dd298e-8aa` (12 agents, 0 errors, ~130m): W-shared → {T7.1∥T7.2} → {T7.3∥T7.4∥T7.6} → T7.5 → assemble-gate + tester audit. Completion pass wired the TopCommand nouns + metabolize verb.
- **RE-GATE** — main-loop independent ×4 (7225 → 7251 → 7269 → **7273**); check / clippy `--workspace --all-targets` -D / pedantic / test all exit 0, PIPESTATUS-gated.
- **PULSE** — ARCHISTRATOR `wf_687a461f-687` FULL GREEN (width 5, 5/5 lanes, 2/2 outside judges, chimera CLEAR; WFE2 #58–62; hopf 5; LCM honest-degraded).
- **JUDGE** — live cross-family SHO (headless `pi 0.80.3` via `openai-codex`=GPT-family): **FAIL/86/BLOCK → r1 → PASS/88 → r2 → PASS/86 → r3 → PASS/92/SEAL-OK**. Caught a HIGH FS-TOCTOU symlink-follow arbitrary-write (P6 scar class re-instantiated in new P7 writers) + a false-green in the NA-1 metabolism gate — both missed by the same-family build judges + forge-tester audit.
- **SEAL** — GATE-LL-6 + GATE-LL-7 receipts, this design.

## Honest residuals (documented, not seal-blocking — risk register / Luke-door)
- **LOW** `ll-memory/src/store.rs` `persist` (~:266–274) still conflates missing-vs-unreadable parent-open — but it is a WRITE path that fail-closes via `StoreError::Write` (not a gate false-green); diagnostic-classification debt only.
- **2 pre-existing concurrency-race test flakes** in untouched files (`cmd/skill.rs` env-var, `profiles/store.rs` TMP_NAME_COUNTER) — both pass single-threaded, not P7 regressions.
- **LIVE operability eval (GATE-LL-7 live-lane)** — honest-degraded, runs post-seal against ≥2 model families when the fleet is live (never fabricated).

## Luke @ 0.A doors
Push `loom-lattice-habitat` standalone both remotes (P5+P6+P7 dirty tree, HEAD `8e438f5`); GATE-LL-7 live operability eval (attended, fleet-live); P7 census `docs(graph)` commit.
