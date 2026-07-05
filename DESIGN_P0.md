# DESIGN_P0 — P0 Scaffold & Contracts · LL-GENESIS-20260705

> P0 ARCHITECT contract document (single writer at genesis). Authorities: spine
> `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (P0 task graph), framework
> `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §5/§6, census SSOT
> `../loom-lattice/gates/member-manifest.toml`, gates SSOT `../loom-lattice/gates/gate-map.toml`
> (GATE-LL-0 row), boundary laws `../loom-lattice/specs/ARCHITECTURE_CRATES.md` §2–§6.
> Phase gate: **GATE-LL-0** (hermetic lane) + **GATE-LL-SPIKE** (split, T0.7) + **GATE-LL-10-STUB** (T0.8).

---

## 1 · Genesis record (what this commit IS — T0.1 partial)

- Standalone git repo at `loom-lattice-habitat/` (G2). Toolchain pinned **1.95.0 / edition 2021** (G5).
- Workspace `Cargo.toml`: resolver 2, **18 members** (13 lib + 3 ops + 2 wasm) under `crates/`, lint wall
  (`unsafe_code=forbid`, `missing_docs=deny`, `clippy::all=deny`, `unwrap_used`/`expect_used=deny` with
  `clippy.toml` test allowance, selected pedantic set at deny).
- Every crate: `#![forbid(unsafe_code)]` + doc header + `[lints] workspace = true`. Later-phase members carry
  `PHASE-LANDS.md`. WASM packages are host-buildable cfg-gated bin stubs (zellij plugins compile as BIN targets
  for `wasm32-wasip1` per zellij-tile convention — `cdylib` is NOT used; the P1 fiber adds `register_plugin!`).
- `schemas/fable-receipt.schema.json` vendored (R-8), sha-verified byte-identical to source and to the
  `../loom-lattice/schemas/` mirror.
- Skeleton crate DAG: **zero inter-crate dependencies at genesis** (trivially loop-free). The BINDING intended
  DAG (fibers must not invert it): `ll-core` ← `ll-protocol` ← {`ll-loom`,`ll-agent`,`ll-comms`,`ll-glass`,
  `ll-navigator`,`ll-gate`,`ll-memory`,`ll-router`,`ll-evolution`,`ll-just`,`ll-runbook`,`ll-fabric`} ←
  `ll-daemon` ← `ll-cli`; WASM pkgs depend only on render-model crates (`ll-glass`/`ll-navigator`) + zellij-tile.
  No crate may depend on `ll-cli` or `ll-daemon` except `ll-cli`→`ll-daemon`(client). Cycles = GATE-LL-0 defect.

### Proof (raw, honest — run 2026-07-06, `RUSTUP_TOOLCHAIN=stable` = rustc 1.95.0)

The named `1.95.0` rustup toolchain is not installed locally and network fetches are forbidden at genesis; host
`stable` **is** `rustc 1.95.0 (59807616e 2026-04-14)` / `cargo 1.95.0`, so proofs ran with
`RUSTUP_TOOLCHAIN=stable`. First provisioned run should `rustup toolchain install 1.95.0` to honor the pin natively.

```
CARGO_TARGET_DIR=./target cargo check                                   → exit 0
cargo clippy --all-targets -- -D warnings                               → exit 0
cargo clippy --all-targets -- -D warnings -W clippy::pedantic           → exit 0
cargo test --lib --release                                              → exit 0 (0 tests — skeleton; 50-test rule binds as fibers land)
cargo metadata --no-deps | jq -r '.packages[].name' | sort
  vs member-manifest canonical names (TBC rows excluded)                → diff exit 0, 18 == 18 BYTE-EXACT
```

(One pedantic round was required: `clippy::doc_markdown` on 5 doc headers — fixed with backticks, re-gated green.)

## 2 · T0.0 TBC resolutions (architect's census stances — final at T0.0 fiber seal)

| TBC row | Resolution at genesis | Grounding |
|---|---|---|
| `ll-stack` | **NOT scaffolded — fold-leaning.** Canonical count stays 18; if the P2 builder keeps ≥3 stack modules it becomes a member in the SAME commit that updates manifest + members.txt (GATE-LL-0 law) | manifest row: "folds into ll-loom if <3 modules — builder's call at P2"; canonical_member_count = 18 excludes TBC |
| `glass-*` beyond `glass-spine` | **Single-host stance:** bay glass modules (Command·Dev·Fleet·Hermes·Warden·Pattern·Signal·Review) compile inside `ll-glass`/host plugin; NO per-module packages minted. Any future mint updates manifest + members.txt same-commit | manifest: corpus tests these via `cargo test -p ll-glass`, never mints package names |
| spike plugin (T0.7) | **Out-of-workspace scratch crate** (e.g. `spike/` with own Cargo.toml, `[workspace]` empty table to detach) — NEVER a workspace member, never in members.txt | manifest: "NOT part of the canonical 18" |
| `lattice-daemon` process / `lattice` binary | bin TARGETS of `ll-daemon` / `ll-cli` respectively — bin targets do not change the cargo-metadata package set | manifest notes on both rows |
| `gates/members.txt` (this repo) | Minted by the **T0.0 fiber** (owns `gates/`), derived from the manifest; genesis diffed against the authority manifest directly (§1 proof) | T0.0 intent |

## 3 · Per-task contracts T0.0–T0.9 (acceptance copied verbatim from spine v2)

Common law for every fiber: forbid(unsafe) · no unwrap/expect outside tests · ≥50 MEANINGFUL tests for the
module(s) it implements · gate on `${PIPESTATUS[0]}` · G6 clean-room (NEVER open Herdr source) · every fiber
re-gated by the main loop with `--all-targets` before phase seal.

| Task | Contract (module surface to build) | validation_cmd (spine) | Acceptance (spine, verbatim) |
|---|---|---|---|
| **T0.0** | `gates/member-manifest.toml` (repo copy synced from authority) + derived `gates/members.txt`; confirm §2 TBC stances; GATE-LL-0 census assert | `cargo metadata --format-version 1 --no-deps \| jq -r '.packages[].name' \| sort \| diff - gates/members.txt` | "exit 0; zero phantom/missing packages; every crate-creating task (T0.1,T1.3,T1.6,T5.1,T5.2,T5.4,T-evo) reconciles to this list" |
| **T0.1** | Workspace + 13 lib crates + pre-declared ops/wasm members, forbid(unsafe) + lint wall, loop-free DAG (§1) — **genesis delivered the skeleton; fiber completes any residue** (e.g. cargo-depgraph acyclic proof) | `CARGO_TARGET_DIR=./target cargo check 2>&1 \| tail -5` | "exit 0; crate list == spec; no cyclic deps (cargo-depgraph acyclic)" |
| **T0.2** | Root `justfile`: default,status,sweep,gate,gate-stack,**gate-stack-live** (R-7),graph-export,runbook-index,loom-plan,fabric-pattern,bay-validate,plan-status; safety-class comment per recipe; explicit exit-code branching (no `set -e`); argv-safe | `just --dump --dump-format json \| jq -e '.recipes\|length>=11'` | "all recipes introspectable; every mutating recipe carries permission-class metadata" |
| **T0.3** | `ll-core`: `lattice.receipt.v1` (fable.receipt.v1 base from `schemas/` + loom + bay) types, hash-chain writer, validator; `lattice receipt validate\|verify --chain` (CLI wiring lands with ll-cli; core logic + fixtures here) | `cargo test -p ll-core receipt 2>&1 \| tail -3` | "≥50 tests incl chain-tamper negative controls" |
| **T0.4** | `ll-protocol` v1: `{id,method,params}` envelope, `PROTOCOL_VERSION=1`, schemars export to `docs/api/lattice-api.schema.json` + DRIFT-FAILING artifact test (Herdr pattern — from framework spec, NOT Herdr source) | `cargo test -p ll-protocol schema_artifact 2>&1 \| tail -3` | "test fails on any type/schema drift; regen documented via env flag" |
| **T0.5** | Bay manifest schema (vendor to `schemas/`) + `bays/*.toml` for the 11 gold bays (purpose, envelope, looms, glass.modules, comms.channels, alarm_budget) + validator (`ll-cli` bay module) | `cargo run -p ll-cli -- bay validate --all 2>&1 \| tail -2` | "11/11 valid; invalid fixture rejected with actionable error" |
| **T0.6** | `ll-gate` anti-pattern scanner v0: unwrap/expect-in-prod, silent-swallow (`.ok()`/`let _=`/`unwrap_or(success)`), focus-next-pane, unpinned-fabric-pattern, `curl -sf\|jq`, stringly IDs at API boundary — as failing tests wired into `just gate` | `just gate 2>&1 \| tail -5` | "scanner runs in gate; seeded violations fail; clean tree passes" |
| **T0.7** | Substrate-capability spike (OUT-OF-WORKSPACE throwaway plugin, tile 0.43.1, burn-in session): PROVE (a) Mouse event delivery (b) plugin-driven focus/tab-switch (c) plugin→daemon command channel (d) tab-bar badge injection; each mints PASS receipt OR pre-authorized keyboard-only downgrade | `scripts/spike-capabilities.sh` (live session + receipt assertions) | "4 capability receipts minted (PASS or DOWNGRADE-AUTHORIZED); GATE-LL-SPIKE receipt gates P1/P3 entry; keyboard-only path recorded where a capability fails" |
| **T0.8** | `ll-evolution` T-evo stub (R21a-shape): proposal/eval/rollback TYPES + judge-outside-the-loop scaffold + Goodhart-guard tests (grader byte-unchanged assertion); armed-apply path structurally absent when unarmed | `cargo test -p ll-evolution goodhart_guard 2>&1 \| tail -3` | "≥50 meaningful tests; grader-byte-unchanged guard reds on seeded grader tamper; apply-unarmed = refused; crate present in cargo metadata; mints GATE-LL-10-STUB receipt (full GATE-LL-10 EVOLUTION stays deferred+armed)" |
| **T0.9** | `ll-core` Merkle-checkpoint anchor receipts (R-13/NA-3, amends T0.3): sealed root every N receipts + incremental verify + cold-segment rotation, append-only preserved | `cargo test -p ll-core merkle_anchor 2>&1 \| tail -3` | "anchor/checkpoint receipt validates under lattice.receipt.v1; incremental verify agrees with full-chain verify on fixtures; rotation never breaks append-only; GATE-LL-0 receipt: merkle-anchor design" |

Phase validation (spine): `just gate` green + **GATE-LL-0 receipt minted** (hermetic criteria per gate-map row:
census byte-match · ≥11 introspectable justfile recipes + gate-stack-live · receipt chain + tamper controls ·
protocol drift test · 11/11 bays · scanner seeded-violation proof · vendored contracts present).

## 4 · Fiber ownership map — 9 build fibers, DISJOINT paths (single-writer law)

No two fibers may write the same path. Root workspace files after genesis are FROZEN except where assigned.

| Fiber | Task(s) | OWNS (exclusive write paths) | Explicitly NOT theirs |
|---|---|---|---|
| **F1 census** | T0.0 | `gates/**` (member-manifest sync, `members.txt`, gate receipts dir bootstrap) | any crate, justfile |
| **F2 workspace** | T0.1 residue | root `Cargo.toml` members list (only if T0.0 resolutions change it), DAG acyclic proof artifact `docs/dag/` | crate internals, justfile |
| **F3 justfile** | T0.2 | `justfile` (root, ALONE), `scripts/gate-*.sh` helpers | `.github/`, crate code |
| **F4 ll-core** | T0.3 + T0.9 | `crates/ll-core/**` (ALONE), `schemas/lattice-receipt*` extension schema | ll-cli receipt subcommand wiring (F6-adjacent; lands P1-P2) |
| **F5 protocol** | T0.4 | `crates/ll-protocol/**`, `docs/api/**` | ll-core types |
| **F6 bays** | T0.5 | `bays/**`, `crates/ll-cli/**` (bay-validate module + bin scaffold), `schemas/bay-manifest*`, invalid-bay fixtures | ll-core, justfile |
| **F7 gate-scanner** | T0.6 | `crates/ll-gate/**`, scanner fixture corpus `crates/ll-gate/fixtures/**` | justfile edits (requests recipe hook from F3 via ledger note) |
| **F8 spike** | T0.7 | `spike/**` (out-of-workspace scratch crate), `scripts/spike-capabilities.sh`, spike receipts under `gates/receipts/spike/` (append-only handoff to F1's dir — coordinate via ledger, files are distinct) | ANY workspace member |
| **F9 evolution-stub** | T0.8 | `crates/ll-evolution/**` (ALONE) | grader/gate config (Goodhart law: the guard asserts the grader is byte-unchanged — F9 may never edit F3/F7 surfaces) |

Cross-fiber contracts: F4 exposes receipt types consumed later by F5/F6/F7 — at P0, fibers that need
not-yet-landed types use their own module-local fixtures rather than adding cross-crate deps out of DAG order.
`PHASE-LANDS.md` files are removed by the fiber that lands the crate's real implementation, same commit.

## 5 · Honesty ledger (genesis)

- **tests: 0** — skeleton only; no test-fitting, no fake counts. The ≥50/module rule binds F4–F9 as they land.
- License **MIT is a genesis choice** — corpus states no license for this repo (framework + README checked
  2026-07-06); flagged in README for Luke @ 0.A override.
- `1.95.0` named toolchain not installed (network forbidden); proof ran on `stable` == rustc 1.95.0 exactly.
- Bay-manifest + autolock schemas (GATE-LL-0 criterion 7) not yet vendored — F1/F6 scope; only the
  fable.receipt.v1 base landed at genesis (it exists at the authority path today; the others have no settled
  source file yet).
- No atuin kv writes, no service/devenv touches, no network fetches, no cargo install occurred.
