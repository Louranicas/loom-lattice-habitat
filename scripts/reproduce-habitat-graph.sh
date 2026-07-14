#!/usr/bin/env bash
# Reproduce the canonical Loom Lattice graph from exact source and extractor revisions.
#
# This script is intentionally fail-closed without `set -e`: every fallible command is checked
# explicitly so a valid no-match from rg cannot terminate the run or be mistaken for success.

SOURCE_SHA="17570d5c3c1f6f867cdd3e81e3a17143565067cc"
EXTRACTOR_SHA="4479bbd0a26812953d33101ba24587e464bbf104"
EXPECTED_NODES=10636
EXPECTED_EDGES=11606
EXPECTED_COMMUNITIES=9484
EXPECTED_INPUTS=334
EXPECTED_REDACTIONS=6
EXPECTED_VAULT_LOCK=".habitat-graph-vault.output-lock"
EXPECTED_VAULT_LOCK_SIGNATURE="habitat-graph.generated-directory-lock.v1"

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd)
if test -z "$script_dir"; then
    printf '%s\n' "error: cannot resolve script directory" >&2
    exit 2
fi
repo_root=$(CDPATH='' cd -- "$script_dir/.." 2>/dev/null && pwd)
extractor_repo="${HABITAT_GRAPH_REPO:-$repo_root/../habitat-graph}"
staging=""

usage() {
    printf '%s\n' \
        "usage: scripts/reproduce-habitat-graph.sh [--extractor-repo PATH] [--staging PATH]" \
        "" \
        "Defaults:" \
        "  --extractor-repo  ../habitat-graph (or HABITAT_GRAPH_REPO)" \
        "  --staging         fresh /tmp directory"
}

while test "$#" -gt 0; do
    case "$1" in
        --extractor-repo)
            if test "$#" -lt 2; then
                printf '%s\n' "error: --extractor-repo requires a path" >&2
                exit 2
            fi
            extractor_repo=$2
            shift 2
            ;;
        --staging)
            if test "$#" -lt 2; then
                printf '%s\n' "error: --staging requires a path" >&2
                exit 2
            fi
            staging=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

if test ! -d "$repo_root/.git" && test ! -f "$repo_root/.git"; then
    fail "Loom repository metadata not found at $repo_root"
fi
if test ! -d "$extractor_repo/.git" && test ! -f "$extractor_repo/.git"; then
    fail "extractor repository metadata not found at $extractor_repo"
fi

source_object=$(git -C "$repo_root" rev-parse "$SOURCE_SHA^{commit}" 2>/dev/null)
if test "$source_object" != "$SOURCE_SHA"; then
    fail "source commit $SOURCE_SHA is unavailable"
fi
if ! git -C "$repo_root" diff --quiet "$SOURCE_SHA" -- crates; then
    fail "current crates/ tree differs from source commit $SOURCE_SHA"
fi

extractor_head=$(git -C "$extractor_repo" rev-parse HEAD 2>/dev/null)
if test "$extractor_head" != "$EXTRACTOR_SHA"; then
    fail "extractor HEAD is $extractor_head; expected $EXTRACTOR_SHA"
fi
if ! git -C "$extractor_repo" diff --quiet || ! git -C "$extractor_repo" diff --cached --quiet; then
    fail "extractor worktree must be clean"
fi

if test -z "$staging"; then
    staging=$(mktemp -d /tmp/loom-lattice-graph-reproduction-XXXXXX)
    if test -z "$staging" || test ! -d "$staging"; then
        fail "cannot create staging directory"
    fi
elif test -e "$staging"; then
    if test ! -d "$staging"; then
        fail "staging path exists and is not a directory: $staging"
    fi
    if test -n "$(ls -A "$staging" 2>/dev/null)"; then
        fail "staging directory must be empty: $staging"
    fi
else
    if ! mkdir -p "$staging"; then
        fail "cannot create staging directory: $staging"
    fi
fi

full_dir="$staging/full"
update_dir="$staging/update"
target_dir="$staging/cargo-target"
if ! mkdir -p "$full_dir" "$update_dir"; then
    fail "cannot create reproduction subdirectories"
fi

printf 'building extractor %s\n' "$EXTRACTOR_SHA"
if ! (cd "$extractor_repo" && CARGO_TARGET_DIR="$target_dir" cargo build --locked --release -p habitat-graph-cli); then
    fail "extractor release build failed"
fi
binary="$target_dir/release/habitat-graph"
if test ! -x "$binary"; then
    fail "extractor binary missing after build: $binary"
fi

printf 'extracting source %s\n' "$SOURCE_SHA"
if ! (cd "$repo_root" && "$binary" extract crates --out "$full_dir/docs" --vault "$full_dir/vault" --svg); then
    fail "full extraction failed"
fi
if ! (cd "$repo_root" && "$binary" update crates --out "$update_dir/docs"); then
    fail "independent update build failed"
fi

for artifact in graph.json GRAPH_REPORT.md graph.html; do
    if ! cmp -s "$full_dir/docs/$artifact" "$update_dir/docs/$artifact"; then
        fail "update output differs from full extraction: $artifact"
    fi
done

nodes=$(jq '.nodes | length' "$full_dir/docs/graph.json")
edges=$(jq '.links | length' "$full_dir/docs/graph.json")
communities=$(jq '[.nodes[].community | select(. != null)] | unique | length' "$full_dir/docs/graph.json")
inputs=$(jq '.manifest.inputs | length' "$update_dir/docs/.habitat-graph-state.json")
redactions=$(jq '[.nodes[] | select(.label == "[REDACTED:api_key]")] | length' "$full_dir/docs/graph.json")

if test "$nodes" -ne "$EXPECTED_NODES"; then fail "node count $nodes != $EXPECTED_NODES"; fi
if test "$edges" -ne "$EXPECTED_EDGES"; then fail "edge count $edges != $EXPECTED_EDGES"; fi
if test "$communities" -ne "$EXPECTED_COMMUNITIES"; then fail "community count $communities != $EXPECTED_COMMUNITIES"; fi
if test "$inputs" -ne "$EXPECTED_INPUTS"; then fail "input count $inputs != $EXPECTED_INPUTS"; fi
if test "$redactions" -ne "$EXPECTED_REDACTIONS"; then fail "redaction count $redactions != $EXPECTED_REDACTIONS"; fi

if ! jq -e '
  ([.nodes[] | select(.label == "run_scan_cli")][0]) as $run |
  ([.nodes[] | select(.label == "scan_paths")][0]) as $scan |
  ([.nodes[] | select(.label == "render_text")][0]) as $render |
  ($run.source_file == "crates/ll-gate/src/bin/scan.rs") and
  any(.links[]; .source == $run.id and .target == $scan.id and .relation == "calls") and
  any(.links[]; .source == $run.id and .target == $render.id and .relation == "calls")
' "$full_dir/docs/graph.json" >/dev/null; then
    fail "run_scan_cli scan/render edge contract is absent"
fi

raw_labels=(
    "api_key_assignment_refused"
    "anthropic_secret_env_var_is_anthropic_api_key"
    "google_secret_env_var_is_google_api_key"
    "openai_secret_env_var_is_openai_api_key"
    "xai_secret_env_var_is_xai_api_key"
    "secrets_scan_flags_raw_api_key_literal"
)
for raw_label in "${raw_labels[@]}"; do
    if rg -F -q -- "$raw_label" "$full_dir/docs/graph.json" "$full_dir/docs/graph.html" "$full_dir/docs/graph.svg" "$full_dir/vault"; then
        fail "raw secret-pattern label survived a public projection: $raw_label"
    fi
done

svg_redactions=$(rg -o -F '[REDACTED:api_key]' "$full_dir/docs/graph.svg" | wc -l)
vault_redaction_files=$(/usr/bin/find "$full_dir/vault" -maxdepth 1 -type f -printf '%f\n' | rg -c '^REDACTED_api_key_n[0-9]+\.md$')
if test "$svg_redactions" -ne "$EXPECTED_REDACTIONS"; then
    fail "SVG redaction count $svg_redactions != $EXPECTED_REDACTIONS"
fi
if test "$vault_redaction_files" -ne "$EXPECTED_REDACTIONS"; then
    fail "vault redaction filename count $vault_redaction_files != $EXPECTED_REDACTIONS"
fi

vault_lock="$full_dir/vault/$EXPECTED_VAULT_LOCK"
if test ! -f "$vault_lock"; then
    fail "generated-directory lock is absent: $vault_lock"
fi
if test "$(cat "$vault_lock")" != "$EXPECTED_VAULT_LOCK_SIGNATURE"; then
    fail "generated-directory lock has an unexpected signature"
fi
vault_lock_mode=$(stat -c '%a' "$vault_lock")
if test "$vault_lock_mode" != "600"; then
    fail "generated-directory lock mode $vault_lock_mode != 600"
fi

# The lock serializes writers but is not a generated public artifact. Hash only the manifest-owned
# vault projection so a fresh extractor process and a checked-in artifact have the same tree.
(
    cd "$full_dir/vault" || exit 1
    /usr/bin/find . -type f ! -path "./$EXPECTED_VAULT_LOCK" -print0 | sort -z | xargs -0 sha256sum
) > "$full_dir/vault.sha256"
if test "$?" -ne 0; then
    fail "vault tree hash generation failed"
fi
vault_files=$(wc -l < "$full_dir/vault.sha256")
if test "$vault_files" -ne 10638; then
    fail "public vault file count $vault_files != 10638"
fi

(
    cd "$full_dir/docs" || exit 1
    sha256sum graph.json GRAPH_REPORT.md graph.html graph.svg
) > "$full_dir/artifacts.sha256"
if test "$?" -ne 0; then
    fail "artifact hash generation failed"
fi
manifest_fingerprint=$(jq -cS '.manifest' "$update_dir/docs/.habitat-graph-state.json" | sha256sum | awk '{print $1}')
vault_fingerprint=$(sha256sum "$full_dir/vault.sha256" | awk '{print $1}')
sidecar_mode=$(stat -c '%a' "$update_dir/docs/.habitat-graph-state.json")
if test "$sidecar_mode" != "600"; then
    fail "incremental sidecar mode $sidecar_mode != 600"
fi

artifact_json=$(awk '{printf "%s\"%s\":\"%s\"", sep, $2, $1; sep=","}' "$full_dir/artifacts.sha256")
if ! jq -n \
    --arg source_sha "$SOURCE_SHA" \
    --arg extractor_sha "$EXTRACTOR_SHA" \
    --arg manifest_fingerprint "$manifest_fingerprint" \
    --arg vault_fingerprint "$vault_fingerprint" \
    --argjson nodes "$nodes" \
    --argjson edges "$edges" \
    --argjson communities "$communities" \
    --argjson inputs "$inputs" \
    --argjson redactions "$redactions" \
    --argjson artifacts "{$artifact_json}" \
    '{
      schema: "loom-lattice.graph-reproduction.v1",
      source_sha: $source_sha,
      extractor_sha: $extractor_sha,
      counts: {nodes: $nodes, edges: $edges, communities: $communities, inputs: $inputs},
      redactions: {api_key_labels: $redactions, raw_labels: 0},
      manifest_fingerprint: $manifest_fingerprint,
      vault_tree_sha256: $vault_fingerprint,
      artifacts: $artifacts,
      full_equals_update: true,
      sidecar_mode: "0600",
      verdict: "PASS"
    }' > "$staging/receipt.json"; then
    fail "receipt generation failed"
fi

printf 'PASS: %s nodes / %s edges / %s communities; %s inputs; %s redactions\n' \
    "$nodes" "$edges" "$communities" "$inputs" "$redactions"
printf 'receipt: %s\n' "$staging/receipt.json"
printf 'artifacts: %s\n' "$full_dir/docs"
printf 'vault: %s\n' "$full_dir/vault"
