# `spike/` — T0.7 GATE-LL-SPIKE substrate-capability spike (F8, THROWAWAY)

> Owner: F8 (spike fiber, DESIGN_P0.md §4). Out-of-workspace scratch crate
> tree — see `spike/Cargo.toml`'s header comment and
> `../gates/member-manifest.toml`'s "spike plugin (T0.7 throwaway)" row.
> **NOT part of the canonical 18-crate census. NEVER add these packages to
> `../gates/members.txt`.**

## What this proves

A zellij-tile 0.43.1 WASM plugin (`plugin/`) that attempts four substrate
capabilities `GATE-LL-SPIKE` requires proof (or a pre-authorized,
recorded downgrade) for — see `../DESIGN_P0.md` §3 T0.7 and
`../gates/gate-map.toml`'s `GATE-LL-SPIKE` row:

- **(a)** Mouse event subscribe/log
- **(b)** plugin-driven focus/tab-switch
- **(c)** plugin -> daemon command channel via `run_command`
- **(d)** tab-bar badge injection

`receipt-tool/` (`ll-spike-receipt`) is the host-side helper that mints,
hash-chains, and validates the four `GATE-LL-SPIKE` capability receipts from
whatever evidence the plugin reports back.

## Layout

```
spike/
├── Cargo.toml          # detached virtual workspace (2 members, throwaway)
├── clippy.toml          # mirrors the parent repo's allow-unwrap-in-tests
├── receipt-tool/         # ll-spike-receipt — host-native lib + CLI (85 tests)
│   └── src/{lib,sha256,receipt,main}.rs
└── plugin/               # ll-spike-plugin — wasm32-wasip1 zellij-tile bin
    └── src/main.rs
```

## Build

```bash
# host-native receipt tool (check/clippy/test all work bare or scoped)
RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target cargo build -p ll-spike-receipt --release

# wasm plugin — MUST use --target; a bare host `cargo build`/`cargo run`
# fails to LINK this crate (zellij_tile's shim imports a wasm-only host
# ABI function, `host_run_plugin_command`, that has no host implementation)
# — this is expected and mirrors the habitat-plugin v0.1.3 G6-open
# precedent exactly (its own CLAUDE.md documents the same host-build
# exclusion). `cargo check`/`cargo clippy` (which don't link) DO succeed
# bare on host for both crates; only `build`/`run` need `--target`.
RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target cargo build -p ll-spike-plugin --target wasm32-wasip1 --release
```

## Run

```bash
# Safe, any time, touches NO zellij session:
scripts/spike-capabilities.sh --selftest

# Conductor-only — drives the REAL 'll-burnin' burn-in session (never
# 'stellar-bee' or any other pre-existing session):
scripts/spike-capabilities.sh --live
```

See the HONESTY NOTE at the top of `../scripts/spike-capabilities.sh`: the
F8 build fiber that authored this tree ran `--selftest` (37/37 bash
assertions + 85 Rust tests, all green) but explicitly did NOT run `--live`
— per its build law, a live zellij session is the conductor's to drive.

## Known, flagged divergence

`ll-spike-receipt`'s minted receipts are a `fable.receipt.v1`-shaped
extension carrying a nested `spike: {capability, gate, ...}` object (see
`receipt-tool/src/receipt.rs` module docs). F1's `GATE-LL-0` receipt
(`../gates/receipts/gate-ll-0/GATE-LL-0-0001-pass.json`) instead puts `gate`
as a top-level sibling of `schema`/`id`/etc. Both are valid supersets of the
vendored base schema (which does not fix additional-property placement);
this is an intentional, cross-fiber-contract-law-compliant divergence (each
fiber uses its own module-local fixtures rather than reaching across the DAG
for not-yet-landed `ll-core` T0.3 types) — flagged here for whoever
reconciles receipt shapes when the real `ll-core` writer lands.
