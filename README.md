# LoomLattice Habitat (LLH)

> **LL-GENESIS-20260705** · P0 skeleton (T0.1 partial) · standalone repo (G2: own git repo — never staged into the workspace superproject)

The ultimate Zellij × Herdr hybrid in Rust: a terminal-native, agent-first environment where **Looms are the
first-class primitive**, the **11-bay** gold topology is the floor plan, **LatticeGlass** (glass-cockpit /
ISA-18.2) is the per-bay mission console, the **Lattice Sidebar/Navigator** is the lattice-wide where-and-who
rail, and every side effect is permission-classed and mints a `lattice.receipt.v1` hash-chain receipt.

## Corpus back-links (build authorities — read before writing)

| Authority | Path |
|---|---|
| Build framework (the ONLY Herdr source for builders — see G6 below) | `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` (§3 exemplars · §5 taxonomy · §6 13-crate map · §7 Sidebar · §8 CLI · §11 organ-triad ritual) |
| Spine (canonical plan, P0–P8, task graph) | `../loom-lattice/PLAN_loomlattice-habitat_20260705.md` |
| Member census SSOT (GATE-LL-0 byte-match law) | `../loom-lattice/gates/member-manifest.toml` |
| Gates SSOT (hermetic `gate-stack` vs live `gate-stack-live`) | `../loom-lattice/gates/gate-map.toml` |
| Crate architecture + boundary laws | `../loom-lattice/specs/ARCHITECTURE_CRATES.md` |
| Gap/NA audit (R-1..R-20) | `../loom-lattice/GAP_AND_NA_ANALYSIS_LL20260705.md` |
| Master plan · specs · vault | `../loom-lattice/PLAN_LOOMLATTICE_HABITAT_MASTER.md` · `../loom-lattice/specs/` · `../loom-lattice/loom-lattice.vault/` |

## G6 CLEAN-ROOM LAW (binding on every builder)

**Builders NEVER open or read Herdr source** (any `herdr` path; AGPL). The framework
(`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §3b/§7) plus the herdr.dev PUBLIC docs already quoted there are
the **only** Herdr inputs. Zellij (MIT) and ORAC/habitat/FABLE own-repo exemplars (framework §3a) MAY be read.
@security-hardening-orchestrator owns the P8 similarity audit (GATE-LL-9).

## Rust bar (LL-GENESIS BUILD LAW)

- Toolchain pinned **1.95.0 / edition 2021** (G5, `rust-toolchain.toml`).
- `#![forbid(unsafe_code)]` in every crate + workspace lint wall (`clippy::all` -D + selected pedantic set).
- No `unwrap()`/`expect()` outside `#[cfg(test)]` (denied by lint; `clippy.toml` scopes the test allowance).
- ≥50 MEANINGFUL tests per implemented module (binds P0-implemented crates; later-phase stubs carry a
  `PHASE-LANDS.md` marker and stay forbid(unsafe)+lint-clean).
- Gate discipline: `CARGO_TARGET_DIR=./target`; chain stages on `${PIPESTATUS[0]}` never `$?`;
  check → clippy -D → pedantic → test.

## Workspace layout

18 canonical members under `crates/` (13 lib + 3 ops + 2 wasm-plugin packages), mirroring
`gates/member-manifest.toml` byte-exact (GATE-LL-0). TBC rows — `ll-stack` (fold-vs-member), extra `glass-*`
packages, the T0.7 spike plugin — are deliberately **not** scaffolded; resolutions recorded in `DESIGN_P0.md` §2.
Vendored contracts live in `schemas/` (R-8: `fable.receipt.v1` base, read-only sourced from
`/mnt/storage-10tb/repos/SPECS/config/fable-receipt.schema.json`).

## License

MIT — the corpus does not state a license decision for this repo (checked framework + README 2026-07-06), so MIT
is adopted per the habitat default and **noted here as a genesis choice** open to Luke @ 0.A override.
