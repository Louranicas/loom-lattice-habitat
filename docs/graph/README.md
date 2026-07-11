# Habitat graph artifacts

Machine-extracted symbol graph of the workspace's Rust source, regenerated
by the external `habitat-graph` extractor. The files here are generated
outputs — do not hand-edit them; their counts and hashes are expected to
reproduce against a fresh extraction of the committed tree.

- `graph.json` — full node/edge/community data (node-link format)
- `GRAPH_REPORT.md` — node/edge/community counts, top hubs, community sizes
- `graph.html` — interactive viewer with the graph data embedded
- `graph.svg` — static render

## Coverage scope

The current extraction covers 328 source files (10,635 nodes, 11,604
edges), including all direct monitoring and benchmark modules and the
observer end-to-end relationships. It is **not** a complete map of every
callable surface in the workspace; known limits of the extractor:

- `fn main` in binary targets is generally not emitted as a node (only 1
  of the workspace's 6 `fn main`s appears). Bin targets are represented
  only through their non-`main` helper functions. In particular,
  `crates/ll-gate/src/bin/scan.rs` — the `ll-gate-scan` anti-pattern
  scanner CLI — contains only `fn main`, so that binary has zero nodes and
  its `main → scan_paths` / `render_text` edges are absent.
- Declaration-only `mod`/`lib` files and non-workspace scripts or spike
  crates contribute no nodes.

Read any "full-stack coverage" description of these artifacts with those
limits in mind: the graph is comprehensive at the library-function level,
not at the binary-entrypoint level. Closing the `fn main` gap requires a
change to the external extractor, not to this repository.
