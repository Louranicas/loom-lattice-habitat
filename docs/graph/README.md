# Habitat graph artifacts

Machine-extracted symbol graph of the workspace's Rust source, regenerated
by the external `habitat-graph` extractor. The files here are generated
outputs — do not hand-edit them; their counts and hashes are expected to
reproduce against a fresh extraction of the committed tree.

Rust source revision: `17570d5c3c1f6f867cdd3e81e3a17143565067cc`.

- `graph.json` — full node/edge/community data (node-link format)
- `GRAPH_REPORT.md` — node/edge/community counts, top hubs, community sizes
- `graph.html` — interactive viewer with the graph data embedded
- `graph.svg` — static render

Reproduce from the repository root with the same committed scan boundary,
using `habitat-graph` built at extractor repository commit
`25d58443a2b913941cb2ed1fc4ecf169dad616ce` (reports `habitat-graph 0.0.0`
and emits graph schema `habitat-graph.graph.v0`, recorded in `graph.json`):

```bash
habitat-graph extract crates --out /tmp/loom-lattice-graph --svg
```

| Artifact | SHA-256 |
|---|---|
| `graph.json` | `8c8afefb87e2f57062d3e6469bad24deb30bfd1fb5be036468dc55236caf1c77` |
| `GRAPH_REPORT.md` | `10066a901d03f62b60c614aa9d86dcae51f6c826f04167707681c7bd57cd768f` |
| `graph.html` | `20099cc6e0378973dfa15574861836e0f3c0b7f91705869f5ad3bc1bab9d88d6` |
| `graph.svg` | `52b38c42cc364129bf60f91927d8c7607305d73a90f199e20e2101596f6bfc80` |

## Coverage scope

The current extraction covers 329 source files (10,636 nodes, 11,606
edges), including all direct monitoring and benchmark modules and the
observer end-to-end relationships. All workspace binary targets now own at
least one file-qualified operational node, including `ll-gate-scan`'s
`run_scan_cli → scan_paths` and `run_scan_cli → render_text` edges. Known
limits of the extractor remain:

- Generic `fn main` labels are globally deduplicated (only 1 of the
  workspace's 7 `fn main`s — 6 binary targets plus the harness-free
  `render_budget` bench — owns that label). Binary behavior is therefore
  represented through file-qualified, non-`main` operational helpers. The
  scanner CLI was refactored to provide such a seam; the graph contains
  `main → run_scan_cli → {scan_paths, render_text}`, although the shared
  `main` label itself remains owned by `glass-spine`.
- Declaration-only `mod`/`lib` files and non-workspace scripts or spike
  crates contribute no nodes. The reproducible scan root is `crates/`, not
  the repository root.

Read any "full-stack coverage" description of these artifacts with those
limits in mind: the committed Rust manifest and every workspace package /
binary operational surface are represented, while per-file ownership of
the generic `main` label requires a future change to the external extractor.
