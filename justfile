# ═══════════════════════════════════════════════════════════════════════════
# justfile — LoomLattice Habitat root front door · LL-GENESIS-20260705 · T0.2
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
