# PHASE-LANDS — `ll-cli`

**Real implementation lands: P1-P2 (T0.5 bay-validate module lands at P0; T2.3 full CLI): the lattice front door (clap), human-first output + --json exact protocol mirror (parity-tested). The lattice binary is a bin TARGET of this crate (T0.0 confirmation, DESIGN_P0.md section 2).**

**T0.5 LANDED (F6 fiber, P0):** the `bay` module (`src/bay/`) — bay-manifest schema
(schemars-derived `BayManifest`/`LoomSeat`/`GlassSection`/`CommsSection`/enums), cross-field
validator (`validate_manifest`), single-file and directory-sweep loaders
(`validate_bay_file`/`validate_dir`), and the `lattice bay validate [--all]` CLI wiring in
`src/bin/lattice.rs`. This satisfies the T0.5 `>=50`-meaningful-test rule for the module it
implements; the rest of the CLI noun surface (sessions, panes, looms, services, ...) remains
scaffolded pending P1-P2.

Pre-declared workspace member (member-manifest.toml scaffold-vs-build
semantics, the GAP-1 cure): scaffolded at P0/T0.1 so the GATE-LL-0
byte-exact member census holds from genesis on; `build_phase` = **P1-P2**.

Until the remainder of its phase lands this crate stays `#![forbid(unsafe_code)]` +
workspace-lint-clean. The >=50-meaningful-tests rule binds per-module as each module lands
(the `bay` module satisfies it now; other P1-P2 modules remain pending).
