# ═══════════════════════════════════════════════════════════════════════════
# justfile — LoomLattice Habitat (standalone repo) front door · LL-GENESIS-20260705 · T0.2
# ═══════════════════════════════════════════════════════════════════════════
# Owner: F3 justfile fiber (DESIGN_P0.md section 4) — exclusive writer of this file and of every
# `scripts/gate-*.sh` helper it calls. No other fiber may edit this file; requests for a new hook
# route through a ledger note (per DESIGN_P0.md's F7 row) rather than a direct edit.
#
# Authorities (read, never Herdr source — G6 clean-room): spine P0 JSON
# `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` (T0.2 task + T5.5 worked examples),
# framework `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` section 8/10 (CLI/recipe
# names), gates SSOT `../loom-lattice/gates/gate-map.toml` ([lanes.hermetic]/[lanes.live], R-7),
# census SSOT `../loom-lattice/gates/member-manifest.toml`.
#
# LL-GENESIS BUILD LAW honored throughout:
#   - every recipe body is exactly ONE line, delegating to a `scripts/gate-*.sh` helper that itself
#     never uses `set -e` and always does its own explicit exit-code branching (the habitat
#     PIPESTATUS/rg-exit-1-is-valid scars are handled INSIDE the scripts, once, correctly);
#   - every parameter is interpolated through `{{quote(...)}}` (verified argv-safe against spaces
#     and embedded quotes — a raw variadic `{{args}}` is NOT: it re-splits on whitespace, so this
#     justfile deliberately uses only named, quoted parameters, never bare `*args`);
#   - `CARGO_TARGET_DIR=./target` and the toolchain fallback (`RUSTUP_TOOLCHAIN=stable`, see
#     DESIGN_P0.md section 1 proof) are set once in `scripts/gate-common.sh`, sourced by every
#     helper, never duplicated per-recipe;
#   - the LAST comment line directly above each recipe is its introspectable `SAFETY-CLASS` tag —
#     `just` keeps only that final line as the recipe's machine-readable `doc` field (verified:
#     `just --dump --dump-format json` -> `.recipes.<name>.doc`), so it is placed deliberately last
#     in every block below, satisfying "permission-class metadata on every mutating recipe" without
#     inventing a bespoke metadata format.
#
# SAFETY-CLASS taxonomy used below:
#   observe          — read-only, zero side effects beyond stdout.
#   build            — writes only under CARGO_TARGET_DIR (./target/, gitignored); no source edit.
#   generate-scratch — writes only generated/derived artifacts under ./target/ (gitignored scratch).
#   wrap-pending     — front door for a not-yet-landed subsystem; today a read-only probe/PENDING
#                      reporter, delegates for real once `cargo metadata` proves the real bin/
#                      subcommand exists (never fabricates success from the genesis CLI scaffold).

set dotenv-load := false

# Lists every recipe (no side effects). Also the default target.
# SAFETY-CLASS: observe
default:
    @just --list

# Read-only workspace/census/artifact-presence snapshot.
# SAFETY-CLASS: observe
status:
    @bash scripts/gate-status.sh

# Fast read-only textual anti-pattern pre-check (rg-based; NOT a replacement for the ll-gate Rust
# scanner that rides inside `gate`).
# SAFETY-CLASS: observe
sweep:
    @bash scripts/gate-sweep.sh

# 4-stage cargo gate (check -> clippy -D -> clippy -D pedantic -> test) plus the ll-gate
# anti-pattern-scanner test suite (T0.6). Writes only under ./target/.
# SAFETY-CLASS: build
gate:
    @bash scripts/gate-run.sh

# Hermetic lane (gates/gate-map.toml [lanes.hermetic]): `gate` plus the GATE-LL-0 census byte-match
# and R-8 vendored-schema presence checks. Fresh-clone/headless-safe.
# SAFETY-CLASS: build
gate-stack:
    @bash scripts/gate-stack.sh

# Live lane (R-7, gates/gate-map.toml [lanes.live]): everything `gate-stack` runs plus
# honest-degraded live-session/live-substrate reporting. Live probes are read-only and OFF by
# default (set LL_LIVE_PROBE_SERVICES=1 to opt in to local :PORT/health checks). Never touches
# devenv, never installs, never fetches unprompted.
# SAFETY-CLASS: build+probe-optional
gate-stack-live:
    @bash scripts/gate-stack-live.sh

# T1.5 burn-in drill front door (conductor-added per DESIGN_P1.md's ledger-note route — the P1
# fiber never edits this file). Default `--selftest` is hermetic: offline KDL structural
# validation, wasm32-wasip1 artifact/build checks, session-name-guard assertions; touches NO
# zellij session. `just burnin-drill mode=--live` is ATTENDED-ONLY (operator-created `ll-burnin`
# session per docs/runbooks/burn-in-bring-up.md; never run headless, never by a fiber).
# SAFETY-CLASS: build
burnin-drill mode="--selftest":
    @bash scripts/burnin-drill.sh {{ quote(mode) }}

# Front door for `lattice graph export` (P7/T7.1). Delegates once real; until then writes an
# interim crate-dependency DOT under ./target/graph/ (gitignored scratch), never into a fiber-owned
# docs/ path. Usage: `just graph-export` or `just graph-export extra='--source docs,src,receipts'`.
# SAFETY-CLASS: wrap-pending
graph-export extra="":
    @bash scripts/gate-graph-export.sh {{ quote(extra) }}

# Front door for `lattice runbook index --roots <R>` (P5/T5.2). Delegates once real; until then
# lists `<roots>/**/*.toml` on disk (read-only). Usage: `just runbook-index` or
# `just runbook-index other-dir`.
# SAFETY-CLASS: wrap-pending
runbook-index roots="runbooks":
    @bash scripts/gate-runbook-index.sh {{ quote(roots) }}

# Front door for the Loom workflow-gating surface (T5.3). Subcommands: status (default) | gate
# (runs `cargo test -p ll-loom gating`) | probe (read-only filesystem registry probe of habitat
# loom surfaces, honest-degraded off-habitat). Usage: `just loom-plan gate` (spine T5.5 example).
# SAFETY-CLASS: observe
loom-plan sub="status":
    @bash scripts/gate-loom-plan.sh {{ quote(sub) }}

# Front door for `lattice fabric run <pattern> --input <F> --dry-run` (P5/T5.4). NEVER
# auto-executes a live/network fabric pattern (that would itself be the "unpinned-fabric-pattern"
# anti-pattern ll-gate scans for, T0.6) — dry-run/interim-check only. Usage: `just fabric-pattern`
# (status) or `just fabric-pattern summarize README.md`.
# SAFETY-CLASS: observe
fabric-pattern pattern="status" input="":
    @bash scripts/gate-fabric-pattern.sh {{ quote(pattern) }} {{ quote(input) }}

# Front door for `lattice bay validate [--all|<bay>]` (T0.5, F6). Delegates once real; until then
# reports bays/*.toml presence on disk (read-only).
# SAFETY-CLASS: wrap-pending
bay-validate bay="--all":
    @bash scripts/gate-bay-validate.sh {{ quote(bay) }}

# Read-only P0 build-progress heuristic (crate skeleton vs implemented) plus sibling
# planning-corpus presence check. Never mints a gate receipt itself.
# SAFETY-CLASS: observe
plan-status:
    @bash scripts/gate-plan-status.sh

# ═══════════════════════════════════════════════════════════════════════════
# P5/T5.5 additions — `ll-*` front doors for the ops-substrate CLI nouns
# (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6,
# `SPEC_p5-ops-resolutions_LL20260707.md` §2/§3). Additive only: every recipe
# below is new; nothing above this block is edited by this fiber (T5.5's
# lease on this file is "new `ll-*` recipes + header retitle ONLY" — the
# `status`/`runbook-index`/`loom-plan`/`fabric-pattern` recipes above remain
# F3's). Each recipe delegates through the `ll_try_lattice` pattern
# (`scripts/gate-common.sh`, sourced read-only) and keeps a fail-soft PENDING
# fallback; `ll_try_lattice` itself asserts the delegation fired for real
# (rejects the genesis scaffold marker + clap's own "unrecognized
# subcommand" parse error), so a PENDING line here is never a false green.
# ═══════════════════════════════════════════════════════════════════════════

# Substrate status aggregation front door (`lattice status`, P5-1:
# `status.substrate`). Requires a running `lattice-daemon`; an honest
# connection failure is reported, never fabricated green.
# SAFETY-CLASS: observe
ll-status:
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice status --json; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-status" "PENDING -- lattice status not wired yet in this checkout"
    exit 0

# Classify one recipe (or, with all=true, every recipe) via `lattice just
# classify` (P5/T5.1). Classification only -- never executes anything.
# SAFETY-CLASS: observe
ll-just-classify recipe="" all="false":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    args=(just classify)
    if [ "{{ all }}" = "true" ]; then
      args+=(--all)
    elif [ -n "{{ recipe }}" ]; then
      args+=("{{ recipe }}")
    fi
    if ll_try_lattice "${args[@]}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-just-classify" "PENDING -- ll-just classify not wired yet in this checkout"
    exit 0

# Classify-then-run one recipe via `lattice just run` (P5/T5.1/T5.5).
# Auto-runnable classes (observe/quality/ops) execute + mint a receipt ONLY
# when receipt=true; mutating/armed classes are always refused fail-closed
# (no live admission gate wired at this layer).
# SAFETY-CLASS: wrap-pending
ll-just-run recipe receipt="false":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    args=(just run "{{ recipe }}")
    if [ "{{ receipt }}" = "true" ]; then
      args+=(--receipt)
    fi
    if ll_try_lattice "${args[@]}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-just-run" "PENDING -- ll-just run not wired yet in this checkout"
    exit 0

# Show one runbook's fields via `lattice runbook show` (P5/T5.2).
# SAFETY-CLASS: observe
ll-runbook-show id roots="runbooks":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice runbook show "{{ id }}" --roots "{{ roots }}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-runbook-show" "PENDING -- ll-runbook show not wired yet in this checkout"
    exit 0

# Evaluate GATE-RB-01..05 for one runbook + mint sub-receipts via `lattice
# runbook validate` (P5/T5.2).
# SAFETY-CLASS: wrap-pending
ll-runbook-validate id roots="runbooks":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice runbook validate "{{ id }}" --roots "{{ roots }}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-runbook-validate" "PENDING -- ll-runbook validate not wired yet in this checkout"
    exit 0

# Walk one runbook's steps (no arm evidence) + mint its completion receipt
# via `lattice runbook run` (P5/T5.2). A halt at an armed step still mints an
# honest Blocked receipt -- never a fabricated Pass.
# SAFETY-CLASS: wrap-pending
ll-runbook-run id roots="runbooks":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice runbook run "{{ id }}" --roots "{{ roots }}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-runbook-run" "PENDING -- ll-runbook run not wired yet in this checkout"
    exit 0

# List every fabric pattern + its resolved pin status via `lattice fabric
# patterns` (P5/T5.4).
# SAFETY-CLASS: observe
ll-fabric-patterns:
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice fabric patterns; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-fabric-patterns" "PENDING -- ll-fabric patterns not wired yet in this checkout"
    exit 0

# Show one fabric pattern's content-hash (hash=true) or full summary via
# `lattice fabric show` (P5/T5.4).
# SAFETY-CLASS: observe
ll-fabric-show pattern hash="false":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    args=(fabric show "{{ pattern }}")
    if [ "{{ hash }}" = "true" ]; then
      args+=(--hash)
    fi
    if ll_try_lattice "${args[@]}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-fabric-show" "PENDING -- ll-fabric show not wired yet in this checkout"
    exit 0

# Plan (dry_run=true, default) or run (dry_run=false, requires receipt=true)
# one fabric pattern against an input file via `lattice fabric run`
# (P5/T5.4). An unpinned/drifted pattern in the dry-run (gate) context is
# refused as a scanner defect, never a warning.
# SAFETY-CLASS: wrap-pending
ll-fabric-run pattern input dry_run="true" receipt="false":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    args=(fabric run "{{ pattern }}" --input "{{ input }}")
    if [ "{{ dry_run }}" = "true" ]; then
      args+=(--dry-run)
    fi
    if [ "{{ receipt }}" = "true" ]; then
      args+=(--receipt)
    fi
    if ll_try_lattice "${args[@]}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-fabric-run" "PENDING -- ll-fabric run not wired yet in this checkout"
    exit 0

# Print a reproducible, read-only pack manifest of the fabric pattern
# inventory via `lattice fabric pack` (P5/T5.4). Never writes to disk.
# SAFETY-CLASS: observe
ll-fabric-pack:
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    if ll_try_lattice fabric pack; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-fabric-pack" "PENDING -- ll-fabric pack not wired yet in this checkout"
    exit 0

# Audit every fabric pattern's pin status via `lattice fabric audit`
# (P5/T5.4). With pinned=true, an unpinned/drifted pattern fails the audit
# (gate-context scanner-defect law); without it, informational only.
# SAFETY-CLASS: wrap-pending
ll-fabric-audit pinned="false":
    #!/usr/bin/env bash
    source scripts/gate-common.sh
    args=(fabric audit)
    if [ "{{ pinned }}" = "true" ]; then
      args+=(--pinned)
    fi
    if ll_try_lattice "${args[@]}"; then
      exit "$LL_DELEGATE_RC"
    fi
    ll_log "ll-fabric-audit" "PENDING -- ll-fabric audit not wired yet in this checkout"
    exit 0

# ═══════════════════════════════════════════════════════════════════════════
# P8 W-shared pre-wave additions — SEAL-lane front doors
# (`SPEC_p6-p8-completion-and-seal_LL20260707.md` §3: P8-3 seal assembler,
# P8-5 security-gate seat/verdict check, T8.3 soak, P8-8 seal-reconcile).
# Additive only: every recipe below is new. Each delegates to a
# `scripts/{seal,security-gate,soak,seal-reconcile}.sh` SKELETON (P8 Wave1)
# that honestly exits 3 (NOT-YET-IMPLEMENTED) rather than fabricating a seal,
# verdict, soak result, or reconciliation — P8 Wave2 fills the real logic in
# behind these same recipe names, unchanged.
# ═══════════════════════════════════════════════════════════════════════════

# GATE-LL-SEAL assembler front door (P8-3): fresh-clone gate-stack over every
# [mvp].hermetic_gates entry + `lattice receipt verify --chain` + GATE-LL-9
# verdict check, minting exactly one GATE-LL-SEAL receipt via the ll_core
# ReceiptChain writer. SKELETON (P8 Wave1): exits 3, mints nothing.
# SAFETY-CLASS: build
seal:
    @bash scripts/seal.sh

# GATE-LL-9 security-gate front door (P8-5): asserts the required
# cross-family judge seat is live and a security verdict receipt
# (Critical/High == 0) is already present before `seal` may proceed. Never
# grades itself. SKELETON (P8 Wave1): exits 3, verifies nothing.
# SAFETY-CLASS: build
security-gate:
    @bash scripts/security-gate.sh

# 30-min soak lane front door (T8.3): perf-budget assertions, breaker-flap
# count, WFE rows per phase, LCM finalize attempt (honest rc), nm-converge.
# Usage: `just soak` (1800s default) or `just soak duration='60'`. SKELETON
# (P8 Wave1): exits 3, measures nothing.
# SAFETY-CLASS: build+probe-optional
soak duration="1800":
    @bash scripts/soak.sh {{ quote(duration) }}

# Seal-reconcile front door (P8-8): 3-way drift check across the corpus SSOT
# `../loom-lattice/gates/gate-map.toml`, the vendored
# `gates/gate-map.snapshot.toml`, and `ll-comms`'s
# `receipt_coverage::expected` fixture — honest-degraded when the sibling
# checkout is absent, never a fabricated match. SKELETON (P8 Wave1): exits 3,
# diffs nothing.
# SAFETY-CLASS: observe
seal-reconcile:
    @bash scripts/seal-reconcile.sh

# SHO verdict import (P8 remediation r4, Finding 3): copies a real
# `sho-p8-*.md` cross-family verdict artifact (authored at the CAMPAIGN's
# workspace-level working record, one level up from this standalone repo)
# INTO this repo's own `state/loomlattice/`, where `security-gate.sh`'s
# (b.3) containment check actually resolves `live_cross_family_sho_source`
# pointers — a fresh clone must be able to verify a seal, so the artifact
# a GATE-LL-9 receipt names must live inside the repo, not only in the
# campaign's outer working copy. Never mints a receipt, never touches
# `gates/receipts/`. Usage: `just sho-verdict-import path='/abs/path/to/sho-p8-verdict.md'`.
# SAFETY-CLASS: build
sho-verdict-import path:
    @bash scripts/sho-verdict-import.sh {{ quote(path) }}
