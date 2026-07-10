# `tests/fixtures/loom_surfaces/` — T5.3 registry-probe fixtures

Vendored, hermetic fixtures for `ll_loom::gating`'s registry probe
(`probe_bin_loom_cli`, `probe_loom_dependencies`, `probe_registry`) and its
`RecordedTierwrightProbe` fixture parser. No test in this crate reads the
real workspace or opens a live socket — every scenario below is a fixed,
checked-in directory tree or text file.

## Filesystem scenarios (`bin/loom-*` + `loom-dependencies`)

| Directory | `bin_loom_cli` | `loom_dependencies` |
|---|---|---|
| `full_presence/` | Present (`loom-cli`, `loom-dispatch`; `not-a-loom-tool` excluded) | Present (`Cargo.toml` found) |
| `absent_all/` | Absent (no `bin/`) | Absent (no `loom-dependencies/`) |
| `bin_only/` | Present | Absent |
| `bin_dir_no_loom_entries/` | Absent (`bin/` exists, no `loom-`-prefixed entry) | Absent |
| `degraded_loom_dependencies/` | Absent | Degraded (`loom-dependencies/` exists, no `Cargo.toml`) |
| `loom_dependencies_is_file/` | Absent | Absent (`loom-dependencies` exists but is a file, not a directory) |
| `this-path-does-not-exist` (not vendored) | Absent | Absent — proves a wholly nonexistent root never panics |

## TIERWRIGHT scenarios (`tierwright/*.txt`)

Each file's content is parsed by `RecordedTierwrightProbe::from_fixture_str`:

| File | Parses to |
|---|---|
| `present.txt` | `SurfaceStatus::Present` |
| `absent.txt` | `SurfaceStatus::Absent` |
| `degraded.txt` | `SurfaceStatus::Degraded { reason: "connection refused" }` |
| `garbled.txt` | `SurfaceStatus::Degraded` (unrecognized content — fail-closed default, never `Present`) |

These `.txt` files are read directly by `tests/gating.rs`'s integration
tests (via `std::fs::read_to_string`) to prove the parser is driven by real
vendored files, not just inline string literals.
