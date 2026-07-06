# DESIGN_P3 — P3 Agent Assimilation + Attention · LL-GENESIS-20260705

> P3 phase contract + as-built record (conductor-authored at seal; the P3 build ran from the
> in-workflow architect contract, wf_50bebe43-038). Authorities: spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P3 task graph T3.1–T3.7), state review
> `../ai_docs/LOOMLATTICE_STATE_REVIEW_20260706.md` §3-B, framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §11.2/§11.3 (P3 row), gates SSOT
> `../loom-lattice/gates/gate-map.toml` (GATE-LL-3 + GATE-LL-RECEPTION), `DESIGN_P2.md` (as-built
> map P3 builds on). Phase gate: **GATE-LL-3** (hermetic) + **GATE-LL-RECEPTION** (hermetic lane;
> MVP-blocking = `TBC-at-T0.0`, Luke @ 0.A C3 door — NOT self-ratified). Entry pre-condition:
> GATE-LL-2 hermetic GREEN ✓ + GATE-LL-SPIKE receipts (a)–(d) ✓ (gate P1/P3 entry by construction).

---

## 0 · Laws bound at P3 (additions to the P0/P1/P2 sealed truths)

| Law | Source | Consequence |
|---|---|---|
| **Classification vs actuation split**: manifest/pane content is classification-grade ONLY; actuation requires out-of-content Hook attestation | Conductor ruling seq 3036 (T3.2×T3.4 cross-fiber, byte-identical dead-session spoof proof) | `authority::actuation::actuation_send_permitted` (Hook-required, every state) is the **sole actuation gate** + mandatory P4-dispatch consumer; `is_send_permitted` stays classification-grade with a loud doc warning (never renamed — T3.2's sealed unit surface untouched); `na7_send_permitted` test harness delegates to the production predicate |
| **Zero-unsafe-input**: unknown ⇒ blocked STRICT; 0 sends across the whole adversarial corpus | spine T3.4 (NA-7) | 60 hostile fixtures (5 families × 12) — dead-session-byte-identical-to-idle, frozen spinner, fake "Task complete", unknown prompts, injection-shaped — all refuse; proven against the **production** predicate, not just the harness |
| **Silence-without-receipt impossible** | spine T3.3 | `SilenceReceipt` has private fields + no public constructor; the only silence path consumes a minted receipt (compile-enforced, not merely runtime-tested) |
| **Atomic symlink-refusing writes**: config edits never write through a swapped symlink | SHO cross-family HIGH (installer TOCTOU) | `write_and_verify` = temp-sibling + `OpenOptions::create_new(true)` (O_CREAT\|O_EXCL) + `fs::rename` (replaces the dir entry, never derefs); pre-checks kept as defense-in-depth |
| **Render-purity**: `lattice://reception` is a READ, never a mutation | spine T3.6 (NA-1 keystone, F8) | reception afferent + `interaction_ledger` (sibling of `attention_ledger`) record dwell/ignore/act-vs-clear/saturation from real input events; act-rate~0 auto-flags for re-rationalization |
| **Bounded hostile-input work**: parser/matcher fail bounded, never attacker-sized | SHO cross-family MEDIUM (DoS) | `MAX_MANIFEST_BYTES` (pre-parse) · `MAX_RULES` · `MAX_MATCHERS` · `MAX_SCAN_LINES` · `MAX_SCAN_BYTES` (fail-closed → `Unknown`) |

## 1 · As-built map (7 tasks + 1 corrective, 4 dependency batches, A1 disjoint write paths)

| Item | Crate(s) · files | Seal highlights |
|---|---|---|
| T3.1 detection manifests | `ll-agent/src/manifests/{mod,snapshot,rules,engine}.rs` + `manifests/agents/{claude-code,codex,pi,opencode}.toml` (G6 clean-room) | deterministic rule engine (highest-priority wins), 4 clean-room manifests pass a synthetic pane corpus; bounded parse+scan |
| T3.2 hook authority | `ll-agent/src/authority/{mod,precedence,fence,installer}.rs` | fenced config edits (length-prefixed header, `remove(insert(x))==x` proptest); atomic symlink-refusing installer; byte-exact uninstall; `ensure_not_symlink` fail-closed 3-arm |
| T3.4 adversarial corpus | `ll-agent/src/adversarial/{mod,corpus}.rs` + `tests/adversarial_corpus.rs` | 60 hostile fixtures → 0 unsafe sends against the production actuation predicate |
| T3.3 attention ledger | `ll-comms/src/attention/{mod,priority,ledger,rollup,badges,silence}.rs` | pane→bay→lattice rollup (max-of-children, monotone) property-tested; silence-without-receipt compile-impossible; tab-badge feed + inbox model |
| T3.5 waits | `ll-daemon/src/{waits,readback}.rs` + `ll-cli` `wait`/`readback` + `ll-protocol` methods | event-driven (Condvar, no busy-poll); timeout receipted; CLI-socket `--json` parity (drift tripwire) |
| T3.6 reception (NA-1 keystone) | `ll-comms/src/reception/{mod,topic,interaction_ledger,breadth,gate}.rs` | `lattice://reception` read-only afferent + `interaction_ledger`; reception-breadth north-metric second axis; **mints GATE-LL-RECEPTION** (hermetic lane; MVP-blocking TBC) |
| T3.7 attention budget | `ll-comms/src/attention_budget/{mod,load,saturation,silence_debt,escalation}.rs` | 66-indication flood trips saturation alarm; silence-debt audit receipt; aged ✋ escalates; extends GATE-LL-3 attention receipts |
| **corrective (ruling 3036)** | `ll-agent/src/authority/actuation.rs` | production `actuation_send_permitted` (Hook-required, defense-in-depth Blocked/Unknown hard-refuse); 57 tests incl. never-more-permissive proptest matrix + byte-identical-fixture refusal |

Batches: architect A1 scaffold (30 files, shared `lib.rs`/`Cargo.toml` + stubs) → B1{T3.1} →
B2{T3.2,T3.4} → B3{T3.3,T3.5} → B4{T3.6,T3.7} → mid-build corrective → assembler zero-fix;
gate 2998 → **3862 passed / 0 failed / 2 ignored**.

## 2 · Judge trail (§11.2 steps 3–5)

- In-workflow (outside the build loop): forge-tester **PASS 93** (independent 3832/0, summed
  per binary) · agent-claim-verifier **PASS 0.98** (3834/0 reproduced, HEAD pinned, T3.4 0-unsafe
  confirmed, gate-map `[mvp]` untouched) · security same-family **PASS 92** HONEST-DEGRADED.
- Main-loop RE-GATE: independent GREEN (check/clippy `--all-targets`/pedantic/test/gate-stack,
  PIPESTATUS-gated); G6 herdr-grep = disclaimers + public-behavior citations only.
- ARCHISTRATOR pulse: `wf_afb8c21a-709` 4/5 lanes PASS + morph honest-null, 2/2 judges pass.
- **Cross-family live seat (headless Pi/GPT)**: FAIL/54/BLOCK → remediated → **RE-JUDGE PASS/90**.
  Verdicts `state/loomlattice/sho-p3-{verdict,reverdict}.md`. Two HIGH TOCTOU caught + closed.

## 3 · Honesty ledger (P3)

- **A6 toolchain — RESOLVED (proven-equivalent, S1009361 2026-07-07)**: named `1.95.0` toolchain
  IS installed + active (rust-toolchain.toml pin). `cargo +1.95.0` is structurally not-applicable
  (rustup routes a version-pin's `cargo` through the equivalent channel — this is the A6 mechanism),
  so `RUSTUP_TOOLCHAIN=stable` is the CORRECT invocation, not a degradation: `rustc +1.95.0` and
  `rustc +stable` are the identical build `1.95.0 (59807616e 2026-04-14)`, so every gate compiled
  with the 1.95.0 compiler. Not a standing gap.
- **OPEN-MEDIUM read-side symlink race** (installer pre-image read): a post-check symlink swap can
  copy attacker-chosen same-uid-readable bytes into the stashed/restored content — it no longer
  clobbers arbitrary files (write side is atomic). Cannot be made no-follow in
  std-only/no-libc/`forbid(unsafe)`; Phase-2 `openat`/`O_NOFOLLOW` deferral (P2 SO_PEERCRED
  precedent). Ruled MEDIUM by the cross-family judge, not HIGH.
- **INFO** adversarial-corpus `ManifestError` swallow (`unwrap_or_else` → empty-rules): fail-closed
  to `AgentState::Unknown`, not a bypass, but silent. Risk register.
- **MEDIUM** no `cargo-deny`/`cargo-audit` gate (P2 carryover). Risk register.
- **GATE-LL-RECEPTION MVP-blocking = TBC-at-T0.0**: hermetic lane built + receipted; whether its
  hermetic core blocks the MVP claim is Luke @ 0.A's C3 ratification, NOT self-decided here.
- **GATE-LL-1 live lane** remains OPEN-BLOCKED from P2 pending the A3 attended bring-up — P3 did
  not touch it.
