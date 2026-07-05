#!/usr/bin/env bash
# scripts/gate-graph-export.sh — backs `just graph-export`.
# SAFETY-CLASS: generate-scratch — writes only under ./target/graph/ (gitignored build-artifact
# scratch); never writes into a fiber-owned source path (e.g. `docs/dag/`, which F2 owns).
#
# Front door for the eventual `lattice graph export` (P7, T7.1 — ll-memory + ll-cli). Wired the same
# way every other not-yet-landed front door in this justfile is: probe `cargo metadata` for the real
# `lattice` bin target and delegate to it once it exists; until then, this is NOT a stub — it
# computes and prints a genuinely useful interim artifact using only tools already on PATH (no
# `cargo install`, no network): a Graphviz DOT of the current crate-dependency graph, derived
# straight from `cargo metadata`'s own resolve graph, written to ./target/graph/crate-deps.dot.
#
# Usage: `just graph-export` (no args needed yet; forwards any extra args to the real `lattice`
# binary once it exists, so the recipe shape never has to change out from under later fibers).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

extra="${1:-}"
if [ -n "$extra" ]; then
  if ll_try_lattice graph export "$extra"; then
    exit "$LL_DELEGATE_RC"
  fi
else
  if ll_try_lattice graph export; then
    exit "$LL_DELEGATE_RC"
  fi
fi

ll_log "graph-export" "PENDING — lattice graph export lands at P7 (T7.1, ll-memory + ll-cli); emitting an interim crate-dependency DOT instead"

if ! ll_have_cmd jq; then
  ll_log "graph-export" "FAIL — jq not found on PATH; cannot derive the interim crate-dependency graph"
  exit 1
fi

meta="$(cargo metadata --format-version 1 2>/dev/null)"
if [ -z "$meta" ]; then
  ll_log "graph-export" "FAIL — cargo metadata did not return valid JSON"
  exit 1
fi

out_dir="target/graph"
mkdir -p "$out_dir"
out_file="${out_dir}/crate-deps.dot"

# Build "pkg -> dep" edges from the resolve graph, restricted to workspace members only (no
# third-party crates.io noise) — that is the loop-free DAG (DESIGN_P0.md section 1) this graph
# exists to make visible.
if printf '%s' "$meta" | jq -r '
  (.workspace_members) as $members
  | . as $root
  | "digraph loomlattice_habitat {",
    "  rankdir=LR;",
    ( $root.packages[] | select(.id as $id | $members | index($id))
      | "  \"" + .name + "\";" ),
    ( $root.resolve.nodes[]
      | select(.id as $id | $members | index($id))
      | . as $node
      | ($root.packages[] | select(.id == $node.id) | .name) as $from
      | $node.deps[]
      | select(.pkg as $id | $members | index($id))
      | ($root.packages[] | select(.id == .pkg) | .name) as $unused
      | "  \"" + $from + "\" -> \"" + ($root.packages[] | select(.id == .pkg) | .name) + "\";"
    ),
    "}"
' > "$out_file" 2>/tmp/gate-graph-export-jq-err; then
  ll_log "graph-export" "wrote ${out_file} ($(wc -l < "$out_file" | tr -d ' ') lines)"
  rm -f /tmp/gate-graph-export-jq-err
  exit 0
else
  ll_log "graph-export" "FAIL — jq filter error while deriving the crate-dependency graph: $(cat /tmp/gate-graph-export-jq-err 2>/dev/null)"
  rm -f /tmp/gate-graph-export-jq-err
  exit 1
fi
