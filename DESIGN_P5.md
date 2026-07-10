# DESIGN_P5 — P5 Ops Substrates · LL-GENESIS-20260705

> P5 phase contract + as-built record (conductor-authored at seal). Authorities: spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P5 block T5.1–T5.5), framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §11.3 (P5 row), gates SSOT
> `../loom-lattice/gates/gate-map.toml` (GATE-LL-OPS), resolution spec
> `SPEC_p5-ops-resolutions` (§1 daemon status.substrate, §3 pinned CLI grammars, §4 Pattern
> Glass), `DESIGN_P4.md` (as-built P4 this builds on). Phase gate: **GATE-LL-OPS** (split lane;
> hermetic core sealed here). Entry pre-condition: GATE-LL-4 hermetic GREEN ✓.

---

## 0 · Laws bound at P5 (additions to the P0–P4 sealed truths)

| Law | Source | Consequence |
|---|---|---|
| **Classify BEFORE execute; unknown = FAIL-CLOSED** | spine T5.1 | `lattice just run <recipe> --receipt` spawns `just <recipe>` (argv, never `sh -c`) ONLY for an auto-runnable class (Observe/Quality/Ops) AND only with `--receipt`; mutating/armed/unknown refused at the CLI layer; a receipt is minted on every real run |
| **Safety is granted only by a POSITIVE structural proof of the body** | live cross-family SHO r1–r5 (fail-open classifier class, 2 HIGH this phase) | no denylist, no name-suffix, no doc/name signal may grant a run path a proof the body was denied; substitution/`<(...)`/`>(...)`/curl/sqlite/redirect all validated by positive proof; `-json` sibling name-inheritance REMOVED (N1); attached `=value` on any unmodeled `just` flag fails closed (H2-residual) |
| **Armed states unreachable from default recipes** | spine T5.2 | `walk_default` = `walk_with_arming(&[])` halts at every armed step; the runbook CLI never spawns a step (`Command::new` absent), only walks + mints receipts; omitted `arm_required`/`armed` inherit the runbook's own `mutating` flag (fail-closed) |
| **A gate that cannot go red is a rubber-stamp** | live GATE-RB validation | GATE-RB-05 goes honestly RED on `daemon-restart` (`abort.safe_stop=false`, UDS bind non-atomic) rather than fabricating all-green; tested `seed_runbooks.rs:145` |
| **No green without receipt** (P4 carry, extended) | spine T5.5 | every front-door live path (`just run`, `runbook validate/run`, `fabric run`) mints an `ll_core::ReceiptChain`-composed receipt; NO second/parallel receipt format is minted (P4 seam consumed, not re-minted) |

## 1 · As-built map (T5.1–T5.5)

| Item | Crate(s) · files | Seal highlights |
|---|---|---|
| T5.1 ll-just classifier | `ll-just/src/{classify,safe_proof,run,dump,siblings}.rs` | six-class taxonomy; positive structural safe-proof (`clause_group_is_safe` + `extract_and_validate_substitutions` recursing `$()`/backtick/`<()`/`>()`); curl GET/HEAD-only proof; sqlite SELECT-only; write-redirect guard; `just` terminal-vs-modifier flag model + attached-value fail-closed; **N1 `-json` fallback removed**; 0 unknown-mutating misfiles on the vendored 149-recipe fixture |
| T5.2 ll-runbook | `ll-runbook/src/{parse,fsm,indexer,gate_rb,receipt,schema,findings}.rs` | 8-field FSM; missing-field fixtures flagged; GATE-RB-01..05 sub-gates (RB-05 load-bearing, honest-RED on daemon-restart); arm-field fail-closed default; 4 seed runbooks armed-unreachable-from-default |
| T5.3 loom gating | `ll-loom` (arc-gate + forbidden run-from-plan transition) | run-from-plan structurally impossible; arc-gate armed+contract-valid+receipt-schema-valid; probe honest on absent surfaces |
| T5.4 ll-fabric | `ll-fabric/src/{pattern,pins,hashutil,provenance,runner,store,context,inventory,model}.rs` | content-hash pinning (2 patterns PINNED live); dry-run planner; provenance receipt `{pattern,hash,model,in/out-hash}`; unpinned blocked in gate context; advisory model-run marked `provenance="advisory"` |
| T5.5 wiring | `ll-cli/src/cmd/{just,runbook,fabric,status}.rs` + `ll-glass` Pattern Glass | 4 live front-door nouns; daemon `status.substrate` Socket-API (live-lane); receipt on every front-door live path |

## 2 · Judge trail

- Main-loop RE-GATE (independent, PIPESTATUS-gated, `--all-targets` + pedantic + both wasm):
  GREEN after build and after each of remediation-3/-4 (5647 → 5679 → 5688 / 0 / 3).
- ARCHISTRATOR pulse: helm lane FULL GREEN 5/5 lanes (route.decision seq 3040/3041) on the initial
  build; plumbing unchanged by the ll-just-only remediations (P4 pulse-once-then-judge-loop pattern).
- **Dual-family SHO, 5 rounds, fail-closed:**
  - Cross-family (headless `pi`, GPT): FAIL rounds on remediation-1/2, **r4 FAIL/78** (H2-residual
    attached-value) → **r5 PASS/94/SEAL**.
  - Same-family (forge-security-architect): **r4 FAIL/45** (N1 `-json` fallback — a HIGH the
    cross-family missed) → **r5 PASS/92/SEAL**.
  - Decorrelation proven: the two families caught different HIGHs in the same round; the same-family
    adjudicated the cross-family's finding down while raising a more severe one.

## 3 · Honesty ledger (P5)

- **Fail-open classifier was the dominant finding class**, as in P4's caller-supplied-authority.
  Five rounds walked it: original HIGHs (name/doc without structural proof) → substitution/curl/just
  laundering → attached-value + the `-json` sibling name-inheritance. The terminating fixes were
  structural: every safe-tier grant now requires a positive proof of the *body*, and the last
  name-based safe-grant (`-json`) was removed. External attack shapes classify Unknown.
- **daemon-restart GATE-RB-05 RED** is intentional honesty (real UDS-bind hazard), not a defect —
  the runbook declares the hazard rather than fabricating safety; `validate` exits 1 to surface it.
- **3 LOW residuals** (risk register): fabric-preview validation gap (`cmd/fabric.rs:266`);
  `split_top_level` newline-not-boundary (unreachable via real `just --dump`); accepted-risk cargo
  `build.rs` auto-run (habitat quality-gate trust model).
- **GATE-LL-OPS live lane** (habitat root justfile live classify; registry probe; status vs live)
  is honest-degraded off-habitat; the hermetic core is GREEN and sealed here.
- **hash_method**: GATE-LL-OPS `hash_self` uses the documented reproducible GATE-LL-4 method; chain
  lineage `hash_prev = 671d37db` (G4) preserved. See the receipt's `hash_method` + STATUS.md.
