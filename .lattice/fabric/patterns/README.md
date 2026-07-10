# `.lattice/fabric/patterns/` — the fabric pattern custom dir (T5.4)

Owned by `ll-fabric` (`crates/ll-fabric`, `ll_fabric::inventory`/`ll_fabric::pins`). This
directory is scanned by `ll_fabric::inventory::PatternInventory::scan_dir` (or
`ll_fabric::store::FabricStore::load`, which loads the inventory and the pin set together).

## Layout

- `<name>.pattern.md` — one pattern per file. The file stem (everything before the
  `.pattern.md` suffix) is the pattern's name; the file's contents are its body (rendered
  against caller input by an injected `ll_fabric::model::ModelInvoker`).
- `pins.toml` — the content-hash pin registry: `[pins]` maps `name -> sha256-hex`. See that
  file's own header comment for how to re-pin a pattern after a deliberate edit.
- Non-matching files (this README, any other doc) are silently skipped by the scanner — only
  `pins.toml` and `*.pattern.md` are meaningful to `ll-fabric`.

## The law this directory exists to enforce

A pattern is **advisory until source-verified**: it may run in a gate/CI context only once its
live content-hash matches the hash recorded here in `pins.toml`. An unpinned or drifted
(pinned-but-changed) pattern reaching a gate context is refused as a typed scanner defect, never
silently treated as a warning. A human-directed advisory run may still execute an unpinned
pattern, but its provenance receipt is honestly marked `advisory`, never silently upgraded to
look pinned. See `ll_fabric::context::RunContext` and `ll_fabric::error::FabricError::
ScannerDefect`.

## Seed patterns (2)

- `summarize` — concise, faithful 3-7 bullet summary of arbitrary input content.
- `extract_wisdom` — durable insights + concrete recommendations, distinct from a plain summary.

Both seed patterns are pinned in `pins.toml` as shipped.
