# schemas/ — vendored contracts (R-8)

| File | Provenance | sha256 |
|---|---|---|
| `fable-receipt.schema.json` (`fable.receipt.v1` base) | READ-ONLY vendored from `/mnt/storage-10tb/repos/SPECS/config/fable-receipt.schema.json` at genesis (2026-07-06); byte-identical copy also vendored to `../loom-lattice/schemas/` per the R-8 dual-vendor law | `1936be70c39e9d151006a7fbf46994c245dd60f52bb2500a3bdcc6d1e6acb42a` |
| `bay-manifest.schema.json` | NOT vendored from an external source — schemars-generated JSON Schema for `ll_cli::bay::BayManifest` (T0.5, F6 fiber). Checked in as a drift-tested artifact: `cargo test -p ll-cli bay_manifest_schema_artifact_matches_vendored_file` fails on any type/schema drift; regenerate with `LL_REGEN_BAY_SCHEMA=1 cargo test -p ll-cli bay_manifest_schema_artifact_matches_vendored_file` | regenerate to recompute — content-derived, not a fixed vendor snapshot |

`lattice.receipt.v1` (T0.3, ll-core) extends the fable base with `loom` + `bay` fields.
Still to vendor per GATE-LL-0 criterion 7 (T0.0 fiber): autolock schemas.
