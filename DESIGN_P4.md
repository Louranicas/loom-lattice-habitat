# DESIGN_P4 — P4 Comms Plane · LL-GENESIS-20260705

> P4 phase contract + as-built record (conductor-authored at seal; the P4 build ran from
> the in-workflow architect contract, `wf_563a4eed-348`). Authorities: schematics
> `../loom-lattice/P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` (§1 seam, §2–§8 task designs,
> §9 do-not-re-mint, §10 task graph, §11 GATE-LL-4), spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P4 block T4.1–T4.7), framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §11.2/§11.3 (P4 row), gates
> SSOT `../loom-lattice/gates/gate-map.toml` (GATE-LL-4), `DESIGN_P3.md` (as-built P4 builds
> on). Phase gate: **GATE-LL-4** (hermetic). Entry pre-condition: GATE-LL-3 hermetic GREEN ✓.

---

## 0 · Laws bound at P4 (additions to the P0–P3 sealed truths)

| Law | Source | Consequence |
|---|---|---|
| **Authority is resolved, never supplied**: `admit()` accepts ONLY the authoritative store + identifier strings; every authority (bay envelope, arming lease, evolution receipt) is resolved INTERNALLY from the store | Live cross-family SHO round 1–4 (caller-supplied-authority class, 3 HIGH) | `admit(store, minter, intent, arming_lease_id: Option<&str>, evolution_receipt_id: Option<&str>, human_approver: Option<&str>)` — no resolver/proof/bundle/token parameter exists; `BayEnvelopeSource`, `ArmedExternalWrite`, `EvolutionApplyBundle`, `from_receipt_row`, `decide` all `pub(crate)` and dropped from the public re-export; provenance enforced (`store.get_receipt` reads the authoritative sealed chain) |
| **Actuation routes through the sole gate**: every dispatch send passes ruling-3036 `actuation_send_permitted` via an unforgeable `SendPermit` | spine T4.2, ruling seq 3036 (P3) | `SendPermit(())` private-field, sole constructor `acquire(&Decision)` calls the production gate; `deliver()` requires a `SendPermit`; 60-fixture corpus through the REAL pipeline → 0 unsafe sends; bypass compile-impossible |
| **Migrations are the single schema truth** | spine T4.1 (ORAC 18-vs-5 drift class) | 12-table blackboard; `schema_parity` red on seeded drift, green on tree; migrations hand-authored, never generated from the runtime schema |
| **Dead service renders degraded, never green** | spine T4.3 | breaker FSM (Closed/Open/HalfOpen, 5/3/10) full table; recorded-probe fixtures hermetic; URL validated at parse (BUG-033 out); LCM honest rc=5; ME `/api/health` |
| **KV dispatch survives daemon death** | spine T4.4 (survivability §7) | 4-rung ladder; dispatch state recoverable from `dispatch_queue` + KV mirror; 2 hermetic daemon-kill drills (GATE-LL-4 criterion #4) |
| **No green without receipt, coverage-qualified** | spine T4.6 (R-15/NA-5) | reconciler over gate-map expected-receipts; seeded fail-open reddens; coverage receipt minted on green ONLY; Warden invariant #9; live-lane drift tripwire vs the real gate-map |
| **A missing judge is a FAILURE, not a degradation** | spine T4.7 (R-16/NA-6) | `REQUIRED_JUDGE_SEATS=[cross-family-sho]`; absent required seat → `RequiredSeatMissing` REFUSE unless an explicit typed `DegradedAuthorization` waives it (§11.4); `SealPermitted` vs `SealRefused` type-distinct |

## 1 · As-built map (7 tasks + R2 rung, 4 dependency batches, A1 disjoint write paths)

| Item | Crate(s) · files | Seal highlights | Tests |
|---|---|---|---|
| T4.1 blackboard | `ll-comms/src/blackboard/{schema,migrations,store}.rs` + `tests/schema_parity.rs` | 12 row types; migrations-as-truth parity (red-on-drift); events append-only; receipts compose `ll-core` ReceiptChain (not re-minted); `get_receipt` authoritative lookup | 81 |
| R2 supply-chain | `deny.toml` + `scripts/{gate-deny,gate-stack,gate-stack-live,deny-selftest}.sh` | offline `cargo deny` bans/licenses/sources rung; Goodhart seeded-ban guard (14/0); advisory scan live-lane honest-degraded | 14 checks |
| T4.2 dispatch | `ll-comms/src/dispatch/{queue,command,permit,sink,error}.rs` + `tests/dispatch_seal.rs` | same-pane serialization + 150ms pacing + latest-wins; READBACK-SEAL; **`SendPermit` unforgeable sole-gate (ruling 3036)**; 60-corpus 0-unsafe-sends; zero-interleave proptest | 73 |
| T4.3 bridges | `ll-comms/src/bridges/{registry,breaker,url,probe,lcm,pv2_registration}.rs` + `tests/breakers.rs` | 8 bridges; breaker FSM full table; URL-validate-at-parse; ME `/api/health`; LCM honest rc=5; PV2 registration client (F6, typed actuation seam) | 110 |
| T4.5 consent | `ll-comms/src/consent/{envelope,audit}.rs` + `tests/envelopes.rs` | command-admission classifier; **authority-resolved-not-supplied (the P4 keystone law)**; Watcher read-only first-branch; external_write absent unarmed; 1 audit row / decision | 84 |
| T4.4 ladder + Glass | `ll-comms/src/ladder/{rung,descent}.rs` + `ll-glass/src/modules/{hermes,warden}/*` | 4-rung ladder; KV-survives-daemon-kill drills; Hermes/Warden Glass stale-never-green | 128 |
| T4.6 receipt-coverage | `ll-comms/src/receipt_coverage/{expected,reconciler,verdict}.rs` | R-15 reconciler; seeded fail-open reddens; coverage receipt on green only; Warden invariant #9; live-lane drift tripwire | 71 |
| T4.7 judge-liveness | `ll-glass/src/modules/review/judge_liveness.rs` | R-16 FAIL-CLOSED; required-seat enforcement; typed `DegradedAuthorization`; found+guarded a vacuous-truth bug (empty census → `NoSeatsTracked`) | 76 |

Batches: architect A1 scaffold (32 files, `SendPermit` + 12 row types frozen at scaffold) →
B1{T4.1, R2} → B2{T4.2, T4.3, T4.5} → B3{T4.4} → B4{T4.6, T4.7} → assembler (zero-fix) →
3 judges. Gate 3862 → **4635 passed / 0 failed / 3 ignored**.

## 2 · Judge trail (§11.2 steps 3–5)

- In-workflow (outside the build loop): forge-tester **PASS 92** (independent 4607/0 summed
  per binary) · agent-claim-verifier **PASS 0.97** VERIFIED-CLEAN (4607 reproduced, HEAD
  pinned, R5 seams single-sited, gate-map `[mvp]` untouched) · forge-security-architect
  **PASS 90** no-Crit/High.
- Main-loop RE-GATE: independent GREEN ×3 (after build, and after each remediation),
  PIPESTATUS-gated, `--all-targets` + pedantic + gate-stack + G6 herdr-grep.
- ARCHISTRATOR pulse: `wf_451a18b6-d9a` helm lane FULL GREEN (5/5 lanes, 2/2 judges,
  chimera clear; route.decision seq 3039; WFE2 #42–46; LCM honest rc=5).
- **Live cross-family SHO (headless `pi`/GPT)**: **FAIL/58 → FAIL/63 → FAIL/66 → PASS/70/SEAL**
  across 3 remediation rounds. Caught 3 HIGH of one class (caller-supplied authority) the
  same-family judges scored LOW/absent; all closed structurally (external exploit probes fail
  to compile: E0603/E0308/E0061). Verdicts `state/loomlattice/sho-p4-{verdict,reverdict,reverdict2,reverdict3}.md`.

## 3 · Honesty ledger (P4)

- **Caller-supplied-authority class** was the dominant finding: the consent plane was first
  built passing *resolved authority objects* into `admit()`. Three SHO rounds walked it
  (arming → bay resolver → evolution bundle); the terminating fix removed every authority
  object from `admit()`'s signature. The same-family build judges missed all three — the
  cross-family seat earned its mandate a third campaign.
- **Advisory-lane red** (`crossbeam-epoch` + 3 unmaintained crates via `zellij` transitive):
  pre-existing, NOT this diff; surfaced *because* the R2 advisory rung was wired. Live-lane
  only, hermetic gate green. Risk-register carryover (the P2/P3 MED supply-chain item, now
  visible and actionable) → Luke door 4.
- **PV2 registration (F6)**: client + recorded-probe fixtures built (closes gap-11 hermetically);
  the live registration POST is an actuation, gated behind the daemon live lane + consent
  admission + VIOLET surfacing — fires under the same attended burn-in as GATE-LL-1.
- **GATE-LL-1 live lane** remains OPEN-BLOCKED from P2 (attended burn-in = Luke door); P4 did
  not touch it. Hermes/Warden Glass live verification queues behind the same session.
- **OPEN-MED read-side installer symlink race** (P2 carryover): Phase-2 `openat`/`O_NOFOLLOW`
  deferral; P4 touched no installer paths.
- **hash_method**: GATE-LL-4's `hash_self` uses a newly-documented reproducible method (the
  P2/P3 method was undocumented/unreproducible); chain lineage `hash_prev` preserved. See the
  receipt's `hash_method` field + `gates/receipts/gate-ll-4/STATUS.md`.
