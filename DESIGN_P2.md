# DESIGN_P2 — P2 Loom Engine + API + CLI · LL-GENESIS-20260705

> P2 phase contract + as-built record (conductor-authored at seal; the P2 build ran from the
> in-workflow architect contract, wf_de511789-068). Authorities: spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P2 task graph, T2.1–T2.7 + A-ledger
> additions from `../ai_docs/LOOMLATTICE_STATE_REVIEW_20260706.md` §3-A), framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §11.2/§11.3 (P2 row), gates SSOT
> `../loom-lattice/gates/gate-map.toml` (GATE-LL-2: hermetic-only lane), `DESIGN_P0.md` (crate DAG),
> `DESIGN_P1.md` (topic registry + spike truths), `docs/rca/burn-in-crash-rca.md` (A1, this phase).
> Phase gate: **GATE-LL-2** (hermetic lane only; `live_criteria = []`). Entry pre-condition:
> GATE-LL-1 hermetic GREEN ✓ (live lane OPEN-BLOCKED → cured path = A1 RCA, landed this phase).

---

## 0 · Laws bound at P2 (additions to the P0/P1 sealed truths)

| Law | Source | Consequence |
|---|---|---|
| **Create-attached session law**: lattice sessions are created with `--new-session-with-layout` (progressive plugin instantiation); attach-to-detached-tab-loaded sessions is a known-fragile substrate shape (intermittent server death, panic reported only to the dying client) | RCA F1/F3/F4 (`docs/rca/burn-in-crash-rca.md`) | Runbook §2 corrected; P5+ session launcher inherits the law; `zellij attach --create-background` forbidden for lattice sessions (default-layout contamination) |
| **route-spin ≠ cause**: "1000 consecutive unknown messages" = route thread on a dead client socket; diagnostic only | RCA F2 | Never triage that log line as the root fault |
| Loom envelope ≤ bay envelope, checked at seat time, seat receipts minted | spine T2.2 | `ll-loom::seating` is the single seat-math authority; mirrors `ll_cli::bay::PermissionEnvelope` variant order without depending on ll-cli |
| Metabolize door: single-door capsule admit, content-hash chain, byte-flip tamper REFUSED, fresh-process restart survival | spine T2.4 (APDF/S1009148 lineage) | `ll-loom::metabolize` + `ll-memory::capsule`; TTL expiry drops to ADVISORY (never silent-delete, never still-authoritative); absent clock ⇒ expire nothing (tick-clock scar) |
| CLI is a protocol mirror: `lattice --json` output ≡ socket response, byte-comparable | spine T2.3 | `json_parity` test is the drift tripwire between ll-cli and ll-daemon |

## 1 · As-built map (10 work items, 4 dependency batches, disjoint write paths)

| Item | Crate(s) · files | Seal highlights |
|---|---|---|
| T2.1 LoomContract v1 | `ll-loom/src/contract.rs` + vendored `schemas/loom-contract.schema.json` (extends workspace `loom_contract.schema.json` 1.0.0→1.1.0, additive) | canonical-JSON→SHA-256 content hash, stable across round-trips; 91 tests; kernel mission-tree fields deliberately out-of-boundary (documented) |
| T2.S SHO carry-overs | `ll-daemon/src/{socket,session_guard,publisher}.rs` · `ll-glass/src/renderkit/age.rs` | fail-closed runtime-dir (temp_dir REFUSED), 0700-parent-before-bind (structural umask close), `--session` pinned + forbidden-names (incl. stellar-bee) validated on every emit; event-topic age label `⟨3m ago⟩` never says stale/fresh |
| T2.T tester minors | `ll-glass/tests/flood.rs` · `scripts/gate-mirror-readonly.sh` (+gate-stack wire) | 100+ alarm storm auto-collapses top-3 + suppressed-receipt; mirror.rs structurally read-only grep-gate in gate-stack |
| T2.2 lifecycle FSM | `ll-loom/src/{lifecycle,seating}.rs` | Drafted..Retired property-tested; illegal transitions rejected; reseat preserves identity/memory/receipts |
| T2.3 socket API + CLI | `ll-daemon/src/api.rs` · `ll-protocol` methods · `ll-cli` (bin `lattice`) | loom/pane/bay/wait/dispatch/receipt/events methods; human-first output + `--json` exact mirror (28 parity tests) |
| T2.4 scoring + metabolize | `ll-loom/src/{scoring,metabolize}.rs` · `ll-memory/src/capsule.rs` | receipt-backed rows, computed-view indices with visible formulas; tamper byte-flip REFUSED; restart_survived in a fresh process |
| T2.5 MVP loop e2e | `ll-daemon/src/mvp.rs` + tests | create→seat→dispatch→wait→score→metabolize→reseat, stub actuator, every arrow receipted; `lattice receipt verify --chain` exit 0 |
| T2.6 onboarding + eval spec | `docs/agent-guide.md` · `model-evals/EVAL_SPEC.md` · `ll-cli` `agent`/`explain`/`skill install-self` · `ll-router` eval_spec_contract | skill self-install byte-verified, target dir flag/env only (no hardcoded home); EVAL SPEC authored at P2, grader≠graded stated (consumed by T7.3/T7.4) |
| T2.7 capsule TTL/decay | `ll-loom/src/capsule_decay.rs` (amends T2.4 door) | expired-TTL → ADVISORY; real-clock decay w/ fail-safe; `metabolize --re-audit` judged re-pass or drop-to-advisory; `--reconcile-seed` stays advisory-only (P7) |
| T2.D lattice-daemon bin | `ll-daemon/src/bin/lattice-daemon.rs` + `ll-cli daemon start|status|stop` (+`run_up`) | first real daemon process: UDS lattice.sock 0600, umask-closed, temp_dir refused, clean SIGTERM/SIGINT (socket unlinked), logs to FILE (SIGPIPE scar); cures P1's "no frame ever flows" honesty item |

Batches: B1{T2.1,T2.S,T2.T} → B2{T2.2} → B3{T2.3,T2.4} → B4{T2.5,T2.6,T2.7,T2.D}; assembler
integrated zero-fix (fibers landed green); gate 1522→**2959 passed / 0 failed**.

## 2 · Judge trail (§11.2 steps 3–5)

- In-workflow (outside the build loop): forge-tester **PASS 94** (independent 2959/0, summed per
  test-binary, not tail-trusted) · security **PASS 92** HONEST-DEGRADED(single-family, build-time)
  · agent-claim-verifier **PASS 0.97** (56/56 files, all named validation tests real, HEAD pinned).
- Main-loop RE-GATE: independent GREEN (check/clippy/pedantic/test/wasm/gate-stack, exit codes
  gated on `PIPESTATUS[0]`).
- **Cross-family live seat**: SHO (Pi/gpt-5.4, Zen pane) dispatched the five-lane P2 verdict —
  result recorded in the GATE-LL-2 receipt + `state/loomlattice/sho-p2-verdict.md` (workspace).
- ARCHISTRATOR per-phase pulse: run + receipts referenced in the campaign ledger.

## 3 · Honesty ledger (P2)

- **A6 toolchain**: named `1.95.0` rustup toolchain still not installed; every gate ran
  `RUSTUP_TOOLCHAIN=stable` (byte-equivalent 1.95.0). Standing until first provisioned run.
- **Supply-chain posture (MEDIUM → risk register)**: no cargo-deny/cargo-audit in the gate;
  P2 deps pinned + advisory-clean at pin time. Wire RustSec check post-genesis.
- **Enforcement seams flagged for future phases**: `mutable_surfaces` accepts absolute paths
  (no write-enforcement exists yet — add rejection at the enforcement seam); infallible-serde
  fallbacks in hash paths should turn loud (expect/unreachable) if inputs ever become fallible.
- **GATE-LL-1 live lane** remains OPEN-BLOCKED pending ONE attended bring-up (A3): daemon now
  exists, RCA mitigations landed — the session proves skeleton + live frames + T1.7 density floor
  + daemon-kill drill together. "≥3 bay glasses live" still structurally capped (single-host
  stance, 2 WASM pkgs) — recorded, not dressed.
- GATE-LL-2 is hermetic-only (`live_criteria=[]` in gate-map) — nothing live is claimed by this seal.
