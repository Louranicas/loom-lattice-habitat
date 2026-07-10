# Vendored fixture (T5.3, R-7)

This `loom-dependencies/` directory deliberately has no `Cargo.toml` —
`probe_loom_dependencies` must render `SurfaceStatus::Degraded` for this
scenario (found, but structurally incomplete), never `Present` and never
`Absent`.
