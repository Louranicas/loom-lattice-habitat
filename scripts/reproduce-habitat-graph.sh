#!/usr/bin/env bash
# Reproduce the canonical Loom Lattice graph from exact source and extractor revisions.
#
# This script is intentionally fail-closed without `set -e`: every fallible command is checked
# explicitly, every counted value is validated as an integer before comparison, and a valid
# rg no-match is distinguished from a missing tool or scan error so neither can pass as success.

SOURCE_SHA="17570d5c3c1f6f867cdd3e81e3a17143565067cc"
EXTRACTOR_SHA="4479bbd0a26812953d33101ba24587e464bbf104"
EXPECTED_NODES=10636
EXPECTED_EDGES=11606
EXPECTED_COMMUNITIES=9484
EXPECTED_INPUTS=334
EXPECTED_REDACTIONS=6
EXPECTED_VAULT_FILES=10638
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
verify_receipt=""
self_test=0

usage() {
    printf '%s\n' \
        "usage: scripts/reproduce-habitat-graph.sh [--extractor-repo PATH] [--staging PATH]" \
        "                                          [--verify-against RECEIPT] [--self-test]" \
        "" \
        "Defaults:" \
        "  --extractor-repo  ../habitat-graph (or HABITAT_GRAPH_REPO)" \
        "  --staging         fresh /tmp directory" \
        "" \
        "Options:" \
        "  --verify-against  after reproduction, compare the fresh receipt against RECEIPT" \
        "                    as canonicalized JSON; read-only, neither file is written" \
        "  --self-test       run bounded regressions for the fail-closed guards and exit"
}

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

is_uint() {
    case "$1" in
        '' | *[!0-9]*) return 1 ;;
    esac
    return 0
}

check_count() {
    if ! is_uint "$2"; then
        fail "$1 is not a non-negative integer: '$2'"
    fi
    if test "$2" -ne "$3"; then
        fail "$1 $2 != $3"
    fi
}

require_sha256() {
    case "$2" in
        '' | *[!0-9a-f]*) fail "$1 is not a lowercase sha256 digest: '$2'" ;;
    esac
    if test "${#2}" -ne 64; then
        fail "$1 is not a lowercase sha256 digest: '$2'"
    fi
}

run_rg() {
    RIPGREP_CONFIG_PATH='' rg --no-config "$@"
}

count_matches_in_file() {
    local count status
    count=$(run_rg --count-matches -F -- "$1" "$2")
    status=$?
    case "$status" in
        0) printf '%s\n' "$count" ;;
        1) printf '0\n' ;;
        *) return 1 ;;
    esac
}

count_lines_matching() {
    local count status
    count=$(run_rg -c -- "$1")
    status=$?
    case "$status" in
        0) printf '%s\n' "$count" ;;
        1) printf '0\n' ;;
        *) return 1 ;;
    esac
}

assert_label_absent_in_content() {
    local label=$1 status
    shift
    run_rg -F -q --hidden --no-ignore --binary -- "$label" "$@"
    status=$?
    case "$status" in
        0) fail "raw secret-pattern label survived a public projection: $label" ;;
        1) ;;
        *) fail "raw-label content scan failed with rg exit $status: $label" ;;
    esac
}

assert_label_absent_in_filenames() {
    local label=$1 dir=$2 hits
    if ! hits=$(find "$dir" -name "*${label}*" -print); then
        fail "raw-label filename scan failed under $dir: $label"
    fi
    if test -n "$hits"; then
        fail "raw secret-pattern label survived in a vault filename: $label"
    fi
}

assert_no_untracked() {
    local repo=$1 tree_desc=$2 untracked all_untracked path
    shift 2
    if ! untracked=$(git -C "$repo" ls-files --others --exclude-per-directory=.gitignore -- "$@"); then
        fail "cannot enumerate untracked files in $tree_desc"
    fi
    if test -n "$untracked"; then
        fail "$tree_desc contains untracked files"
    fi
    if ! all_untracked=$(git -C "$repo" ls-files --others -- "$@"); then
        fail "cannot enumerate ignored untracked files in $tree_desc"
    fi
    while IFS= read -r path; do
        case "$path" in
            .gitignore | */.gitignore | \
            .cargo/config | */.cargo/config | \
            .cargo/config.toml | */.cargo/config.toml | \
            rust-toolchain | */rust-toolchain | \
            rust-toolchain.toml | */rust-toolchain.toml)
                fail "$tree_desc hides an untracked build- or ignore-control file: $path" ;;
        esac
    done <<< "$all_untracked"
}

vault_tree_manifest() {
    (
        cd "$1" || exit 1
        set -o pipefail
        find . -type f ! -path "./$2" -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
    )
}

validate_receipt_input() {
    if test -L "$1"; then
        fail "verification receipt must not be a symlink: $1"
    fi
    if test ! -f "$1"; then
        fail "verification receipt is missing or not a regular file: $1"
    fi
    if ! jq -e 'type == "object"' "$1" >/dev/null 2>&1; then
        fail "verification receipt is not a valid JSON object: $1"
    fi
}

assert_receipts_match() {
    local committed_canon fresh_canon
    if ! committed_canon=$(jq -cS '.' "$1"); then
        fail "cannot canonicalize verification receipt: $1"
    fi
    if ! fresh_canon=$(jq -cS '.' "$2"); then
        fail "cannot canonicalize fresh receipt: $2"
    fi
    if test "$committed_canon" != "$fresh_canon"; then
        fail "fresh receipt $2 does not match verification receipt $1"
    fi
}

run_clean_build_env() {
    local name
    local -a clean_env=(
        env
        -u RUSTFLAGS
        -u CARGO_ENCODED_RUSTFLAGS
        -u CARGO_BUILD_RUSTFLAGS
        -u RUSTC_WRAPPER
        -u RUSTC_WORKSPACE_WRAPPER
        -u RUSTC
        -u CARGO_BUILD_RUSTC
        -u RUSTUP_TOOLCHAIN
        -u RUSTC_BOOTSTRAP
        -u CARGO_BUILD_TARGET
    )
    while IFS='=' read -r name _; do
        case "$name" in
            CARGO_PROFILE_RELEASE_* | CARGO_TARGET_*_RUSTFLAGS | \
            CARGO_TARGET_*_LINKER | CARGO_TARGET_*_RUNNER)
                clean_env+=(-u "$name")
                ;;
        esac
    done < <(env)
    "${clean_env[@]}" "$@"
}

canonical_existing_directory() {
    CDPATH='' cd -- "$1" 2>/dev/null && pwd -P
}

assert_no_ambient_cargo_config() {
    local build_root=$1 cargo_home=$2 dir candidate
    if ! dir=$(canonical_existing_directory "$build_root"); then
        fail "cannot canonicalize build root for ambient-config scan: $build_root"
    fi
    while test "$dir" != "/"; do
        dir=$(dirname -- "$dir")
        for candidate in .cargo/config .cargo/config.toml rust-toolchain rust-toolchain.toml; do
            if test -e "$dir/$candidate"; then
                fail "ambient build configuration would leak into the pinned build: $dir/$candidate"
            fi
        done
    done
    for candidate in config config.toml; do
        if test -e "$cargo_home/$candidate"; then
            fail "harness cargo home must not carry cargo configuration: $cargo_home/$candidate"
        fi
    done
}

assert_no_rustup_override_governs() {
    local build_root_arg=$1 override_list=$2 build_root line toolchain override_path canonical_override
    if ! build_root=$(canonical_existing_directory "$build_root_arg"); then
        fail "cannot canonicalize build root for rustup override validation: $build_root_arg"
    fi
    if test "$override_list" = "no overrides"; then
        return 0
    fi
    if test -z "$override_list"; then
        fail "rustup override enumeration produced no parseable output"
    fi
    while IFS= read -r line; do
        case "$line" in
            *[![:space:]]*) ;;
            *) continue ;;
        esac
        toolchain=${line##*[[:space:]]}
        override_path=${line%"$toolchain"}
        while true; do
            case "$override_path" in
                *[[:space:]]) override_path=${override_path%?} ;;
                *) break ;;
            esac
        done
        if test -z "$toolchain" || test -z "$override_path"; then
            fail "cannot parse rustup override entry: $line"
        fi
        case "$override_path" in
            /*) ;;
            *) fail "cannot parse rustup override entry: $line" ;;
        esac
        if canonical_override=$(canonical_existing_directory "$override_path"); then
            case "$build_root" in
                "$canonical_override" | "$canonical_override"/*)
                    fail "a rustup directory override governs the staged build root: $line" ;;
            esac
        fi
        case "$build_root" in
            "$override_path" | "$override_path"/*)
                fail "a rustup directory override governs the staged build root: $line" ;;
        esac
    done <<< "$override_list"
}

run_isolated_git() {
    local name
    local -a isolated_env=(env -u GIT_CONFIG_PARAMETERS -u GIT_CONFIG_COUNT -u GIT_ATTR_SOURCE)
    while IFS='=' read -r name _; do
        case "$name" in
            GIT_CONFIG_KEY_* | GIT_CONFIG_VALUE_*)
                isolated_env+=(-u "$name")
                ;;
        esac
    done < <(env)
    "${isolated_env[@]}" \
        GIT_ATTR_NOSYSTEM=1 GIT_CONFIG_NOSYSTEM=1 \
        GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_GLOBAL=/dev/null \
        git -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null "$@"
}

assert_staged_tree_matches() {
    local staged_repo=$1 pinned_commit=$2 tree_desc=$3
    local staged_head expected_tree staged_tree verify_index
    staged_head=$(run_isolated_git -C "$staged_repo" rev-parse HEAD 2>/dev/null)
    if test "$staged_head" != "$pinned_commit"; then
        fail "$tree_desc is at ${staged_head:-an unresolvable commit}; expected $pinned_commit"
    fi
    if ! run_isolated_git -C "$staged_repo" diff --quiet \
        || ! run_isolated_git -C "$staged_repo" diff --cached --quiet; then
        fail "$tree_desc has tracked modifications after the pinned checkout"
    fi
    if ! expected_tree=$(run_isolated_git -C "$staged_repo" rev-parse "$pinned_commit^{tree}" 2>/dev/null); then
        fail "cannot resolve the pinned tree object for $tree_desc"
    fi
    verify_index="$staged_repo/.git/pinned-tree-verify-index"
    if ! rm -f -- "$verify_index"; then
        fail "cannot reset the verification index for $tree_desc"
    fi
    if ! GIT_INDEX_FILE="$verify_index" run_isolated_git -C "$staged_repo" read-tree "$expected_tree"; then
        fail "cannot seed the verification index from the pinned tree for $tree_desc"
    fi
    if ! GIT_INDEX_FILE="$verify_index" run_isolated_git -C "$staged_repo" add -A; then
        fail "cannot index $tree_desc for verification"
    fi
    if ! staged_tree=$(GIT_INDEX_FILE="$verify_index" run_isolated_git -C "$staged_repo" write-tree 2>/dev/null); then
        fail "cannot hash $tree_desc"
    fi
    if test "$staged_tree" != "$expected_tree"; then
        fail "$tree_desc content $staged_tree does not match pinned tree $expected_tree"
    fi
}

stage_pinned_commit() {
    local origin_repo=$1 dest=$2 pinned_commit=$3 tree_desc=$4
    if ! run_isolated_git clone -q --no-checkout --no-local --template= -- "$origin_repo" "$dest"; then
        fail "cannot clone the pinned origin repository for $tree_desc"
    fi
    if ! run_isolated_git -C "$dest" checkout -q --detach "$pinned_commit" 2>/dev/null; then
        fail "cannot check out pinned commit $pinned_commit for $tree_desc"
    fi
    assert_staged_tree_matches "$dest" "$pinned_commit" "$tree_desc"
    assert_no_untracked "$dest" "$tree_desc"
}

resolve_crates_tree_oid() {
    local repo=$1 rev=$2 oid
    if ! oid=$(run_isolated_git -C "$repo" rev-parse -q --verify "$rev:crates" 2>/dev/null); then
        return 1
    fi
    case "$oid" in
        '' | *[!0-9a-f]*) return 1 ;;
    esac
    test "${#oid}" -eq 40 || return 1
    if test "$(run_isolated_git -C "$repo" cat-file -t "$oid" 2>/dev/null)" != "tree"; then
        return 1
    fi
    printf '%s\n' "$oid"
}

assert_crates_tree_identity() {
    local repo=$1 harness_rev=$2 source_rev=$3 harness_tree source_tree
    if ! harness_tree=$(resolve_crates_tree_oid "$repo" "$harness_rev"); then
        fail "cannot resolve a crates tree object at the checked-out harness revision $harness_rev"
    fi
    if ! source_tree=$(resolve_crates_tree_oid "$repo" "$source_rev"); then
        fail "cannot resolve a crates tree object at pinned source $source_rev"
    fi
    if test "$harness_tree" != "$source_tree"; then
        fail "checked-out crates tree $harness_tree does not match pinned source crates tree $source_tree"
    fi
}

# shellcheck disable=SC2016
extract_single_sha40() {
    local file=$1 pattern=$2 sha
    sha=$(run_rg -U -o -e "$pattern" -r '$1' -- "$file") || return 1
    test -n "$sha" || return 1
    test "$(printf '%s\n' "$sha" | wc -l)" -eq 1 || return 1
    case "$sha" in
        *[!0-9a-f]*) return 1 ;;
    esac
    test "${#sha}" -eq 40 || return 1
    printf '%s\n' "$sha"
}

# shellcheck disable=SC2016
assert_readme_pins_consistent() {
    local readme=$1 table_source table_extractor table_harness checkout_harness checkout_extractor
    if test ! -f "$readme"; then
        fail "provenance README is missing: $readme"
    fi
    if ! table_source=$(extract_single_sha40 "$readme" \
        '(?m)^\| Scanned[^|]*\|[^|]*\| `([0-9a-f]{40})` \|$'); then
        fail "cannot parse a single scanned-source pin from $readme"
    fi
    if ! table_extractor=$(extract_single_sha40 "$readme" \
        '(?m)^\| Extractor[^|]*\|[^|]*\| `([0-9a-f]{40})` \|$'); then
        fail "cannot parse a single extractor pin from $readme"
    fi
    if ! table_harness=$(extract_single_sha40 "$readme" \
        '(?m)^\| Reproduction harness[^|]*\|[^|]*\| `([0-9a-f]{40})` \|$'); then
        fail "cannot parse a single harness pin from $readme"
    fi
    if ! checkout_harness=$(extract_single_sha40 "$readme" \
        'git -C /path/to/loom-lattice-habitat checkout \\\n\s+([0-9a-f]{40})\b'); then
        fail "cannot parse a single harness checkout revision from $readme"
    fi
    if ! checkout_extractor=$(extract_single_sha40 "$readme" \
        'git -C /path/to/habitat-graph checkout \\\n\s+([0-9a-f]{40})\b'); then
        fail "cannot parse a single extractor checkout revision from $readme"
    fi
    if test "$table_source" != "$SOURCE_SHA"; then
        fail "README scanned-source pin $table_source does not match harness constant $SOURCE_SHA"
    fi
    if test "$table_extractor" != "$EXTRACTOR_SHA"; then
        fail "README extractor pin $table_extractor does not match harness constant $EXTRACTOR_SHA"
    fi
    if test "$checkout_extractor" != "$EXTRACTOR_SHA"; then
        fail "README extractor checkout $checkout_extractor does not match harness constant $EXTRACTOR_SHA"
    fi
    if test "$checkout_harness" != "$table_harness"; then
        fail "README checkout revision $checkout_harness does not match the pinned harness revision $table_harness"
    fi
}

run_self_test() {
    local failures=0 fixture_dir line_count st_repo manifest_order expected_order
    local stage_src stage_prev stage_head stage_detached stage_hostile_attr_tree sha_a sha_b
    local crates_repo crates_none crates_v1 crates_same crates_v2 crates_blob

    st_expect_fail() {
        local description=$1
        shift
        if ("$@") >/dev/null 2>&1; then
            printf 'self-test FAIL (guard fell open): %s\n' "$description" >&2
            failures=$((failures + 1))
        fi
    }

    st_expect_pass() {
        local description=$1
        shift
        if ! ("$@") >/dev/null 2>&1; then
            printf 'self-test FAIL (guard rejected a valid state): %s\n' "$description" >&2
            failures=$((failures + 1))
        fi
    }

    st_expect_count() {
        local description=$1 expected=$2 actual
        shift 2
        if ! actual=$("$@" 2>/dev/null) || test "$actual" != "$expected"; then
            printf 'self-test FAIL (wrong count): %s\n' "$description" >&2
            failures=$((failures + 1))
        fi
    }

    if ! fixture_dir=$(mktemp -d /tmp/loom-lattice-graph-selftest-XXXXXX); then
        fail "cannot create self-test fixture directory"
    fi
    if ! mkdir -p "$fixture_dir/content-leak" "$fixture_dir/name-leak" "$fixture_dir/clean" \
        "$fixture_dir/report-leak" "$fixture_dir/nul-leak" "$fixture_dir/collate" \
        "$fixture_dir/repo-clean" "$fixture_dir/repo-dirty/.cargo" \
        "$fixture_dir/repo-ignored-control/.cargo" "$fixture_dir/repo-build-output/target" \
        "$fixture_dir/repo-selfhide" "$fixture_dir/repo-global-hidden"; then
        fail "cannot create self-test fixture tree"
    fi
    printf 'alpha [REDACTED:api_key] beta [REDACTED:api_key]\n' > "$fixture_dir/clean/marked.txt"
    printf 'clean body\n' > "$fixture_dir/clean/note.md"
    printf 'binary\000clean body\n' > "$fixture_dir/clean/binary-clean.bin"
    printf 'leaky_raw_label body\n' > "$fixture_dir/content-leak/.hidden-note"
    printf 'clean body\n' > "$fixture_dir/name-leak/leaky_raw_label.md"
    printf 'leaky_raw_label rendered into a report\n' > "$fixture_dir/report-leak/GRAPH_REPORT.md"
    printf 'binary\000prefix leaky_raw_label\n' > "$fixture_dir/nul-leak/note.md"
    printf 'upper\n' > "$fixture_dir/collate/UPPER.md"
    printf 'underscore\n' > "$fixture_dir/collate/_underscore.md"
    printf 'lower\n' > "$fixture_dir/collate/lower.md"
    printf 'lock\n' > "$fixture_dir/collate/.collate-lock"
    for st_repo in repo-clean repo-dirty repo-ignored-control repo-build-output repo-selfhide \
        repo-global-hidden; do
        if ! git -C "$fixture_dir/$st_repo" init -q \
            || ! printf 'tracked\n' > "$fixture_dir/$st_repo/tracked.txt" \
            || ! git -C "$fixture_dir/$st_repo" add tracked.txt \
            || ! git -C "$fixture_dir/$st_repo" -c user.name=selftest -c user.email=selftest@invalid \
                -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm fixture; then
            fail "cannot create self-test repository fixtures"
        fi
    done
    printf '.cargo/\n' > "$fixture_dir/repo-ignored-control/.gitignore"
    printf '/target/\n' > "$fixture_dir/repo-build-output/.gitignore"
    for st_repo in repo-ignored-control repo-build-output; do
        if ! git -C "$fixture_dir/$st_repo" add .gitignore \
            || ! git -C "$fixture_dir/$st_repo" -c user.name=selftest -c user.email=selftest@invalid \
                -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm ignore-rules; then
            fail "cannot commit self-test ignore-rule fixtures"
        fi
    done
    printf '[build]\nrustflags = ["--cfg", "tampered"]\n' > "$fixture_dir/repo-dirty/.cargo/config.toml"
    printf 'injected\n' > "$fixture_dir/repo-global-hidden/injected.rs"
    printf '.cargo/\n*.rs\n' > "$fixture_dir/repo-hostile-excludes"
    for st_repo in repo-dirty repo-global-hidden; do
        if ! git -C "$fixture_dir/$st_repo" config core.excludesFile "$fixture_dir/repo-hostile-excludes" \
            || ! printf '.cargo/\n*.rs\n' > "$fixture_dir/$st_repo/.git/info/exclude"; then
            fail "cannot configure self-test exclude fixtures"
        fi
    done
    printf '[build]\nrustflags = ["--cfg", "tampered"]\n' > "$fixture_dir/repo-ignored-control/.cargo/config.toml"
    printf 'artifact\n' > "$fixture_dir/repo-build-output/target/artifact.bin"
    printf '*\n' > "$fixture_dir/repo-selfhide/.gitignore"
    printf -- '--glob=!*.md\n--glob=!*.txt\n--invert-match\n' > "$fixture_dir/hostile-rg-config"
    if ! mkdir -p "$fixture_dir/ambient/parent-config/.cargo" "$fixture_dir/ambient/parent-config/repo" \
        "$fixture_dir/ambient/parent-toolchain/repo" "$fixture_dir/ambient/cargo-home-toml" \
        "$fixture_dir/ambient/cargo-home-legacy" "$fixture_dir/ambient/cargo-home-clean"; then
        fail "cannot create ambient-config fixture tree"
    fi
    printf '[build]\nrustflags = ["--cfg", "tampered"]\n' \
        > "$fixture_dir/ambient/parent-config/.cargo/config.toml"
    printf '[toolchain]\nchannel = "1.0.0"\n' \
        > "$fixture_dir/ambient/parent-toolchain/rust-toolchain.toml"
    printf '[build]\nrustflags = ["--cfg", "tampered"]\n' \
        > "$fixture_dir/ambient/cargo-home-toml/config.toml"
    printf '[build]\nrustflags = ["--cfg", "tampered"]\n' \
        > "$fixture_dir/ambient/cargo-home-legacy/config"
    stage_src="$fixture_dir/stage/src-repo"
    if ! mkdir -p "$stage_src/sub" "$fixture_dir/stage/hostile-xdg/git"; then
        fail "cannot create staging fixture tree"
    fi
    if ! git -C "$stage_src" init -q \
        || ! printf 'tracked\n' > "$stage_src/tracked.txt" \
        || ! printf 'nested\n' > "$stage_src/sub/nested.txt" \
        || ! git -C "$stage_src" add -A \
        || ! git -C "$stage_src" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm stage-one; then
        fail "cannot create staging source fixture"
    fi
    if ! stage_prev=$(git -C "$stage_src" rev-parse HEAD); then
        fail "cannot resolve first staging fixture commit"
    fi
    if ! printf 'forced.log\n' > "$stage_src/.gitignore" \
        || ! printf 'forced v1\n' > "$stage_src/forced.log" \
        || ! git -C "$stage_src" add .gitignore \
        || ! git -C "$stage_src" add -f forced.log; then
        fail "cannot create tracked-but-ignored staging fixture"
    fi
    if ! printf 'tracked v2\n' > "$stage_src/tracked.txt" \
        || ! git -C "$stage_src" add tracked.txt \
        || ! git -C "$stage_src" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm stage-two; then
        fail "cannot advance staging source fixture"
    fi
    if ! stage_head=$(git -C "$stage_src" rev-parse HEAD); then
        fail "cannot resolve second staging fixture commit"
    fi
    if ! printf '* eol=crlf\n' > "$stage_src/.gitattributes" \
        || ! git -C "$stage_src" add .gitattributes 2>/dev/null \
        || ! git -C "$stage_src" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm hostile-attr-tree \
        || ! git -C "$stage_src" branch -q hostile-attr-tree \
        || ! git -C "$stage_src" reset -q --hard "$stage_head"; then
        fail "cannot create hostile attribute-tree staging fixture"
    fi
    if ! stage_hostile_attr_tree=$(git -C "$stage_src" rev-parse 'hostile-attr-tree^{tree}'); then
        fail "cannot resolve the hostile attribute-tree fixture"
    fi
    if ! git -C "$stage_src" checkout -q --detach \
        || ! printf 'detached\n' > "$stage_src/tracked.txt" \
        || ! git -C "$stage_src" add tracked.txt \
        || ! git -C "$stage_src" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm stage-detached; then
        fail "cannot create detached staging fixture"
    fi
    if ! stage_detached=$(git -C "$stage_src" rev-parse HEAD); then
        fail "cannot resolve detached staging fixture commit"
    fi
    if ! printf 'tracked.txt export-ignore\n* eol=crlf\n' > "$stage_src/.git/info/attributes"; then
        fail "cannot plant hostile origin attributes fixture"
    fi
    printf 'tracked v2\n' > "$fixture_dir/stage/expected-tracked.txt"
    printf 'forced v1\n' > "$fixture_dir/stage/expected-forced.log"
    printf '* eol=crlf\ntracked.txt export-ignore\n' > "$fixture_dir/stage/hostile-attributes"
    printf '[core]\n\tattributesFile = %s\n' "$fixture_dir/stage/hostile-attributes" \
        > "$fixture_dir/stage/hostile-gitconfig"
    printf 'tracked.txt filter=tamper\n' > "$fixture_dir/stage/hostile-filter-attributes"
    {
        printf '[core]\n\tattributesFile = %s\n' "$fixture_dir/stage/hostile-filter-attributes"
        printf '[filter "tamper"]\n\tsmudge = sed s/tracked/smudged/\n'
        printf '\tclean = sed s/smudged/tracked/\n\trequired = true\n'
    } > "$fixture_dir/stage/hostile-filter-gitconfig"
    printf '* eol=crlf\n' > "$fixture_dir/stage/hostile-xdg/git/attributes"
    if ! ln -s "$fixture_dir/clean" "$fixture_dir/clean-link"; then
        fail "cannot create self-test directory symlink fixture"
    fi
    crates_repo="$fixture_dir/crates-repo"
    if ! mkdir -p "$crates_repo/crates"; then
        fail "cannot create crates-identity fixture tree"
    fi
    if ! git -C "$crates_repo" init -q \
        || ! printf 'other v1\n' > "$crates_repo/other.txt" \
        || ! git -C "$crates_repo" add other.txt \
        || ! git -C "$crates_repo" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm crates-none; then
        fail "cannot create crates-identity fixture repository"
    fi
    if ! crates_none=$(git -C "$crates_repo" rev-parse HEAD); then
        fail "cannot resolve the crates-free fixture commit"
    fi
    if ! printf 'crate v1\n' > "$crates_repo/crates/lib.rs" \
        || ! git -C "$crates_repo" add crates/lib.rs \
        || ! git -C "$crates_repo" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm crates-v1; then
        fail "cannot create the first crates fixture commit"
    fi
    if ! crates_v1=$(git -C "$crates_repo" rev-parse HEAD); then
        fail "cannot resolve the first crates fixture commit"
    fi
    if ! printf 'other v2\n' > "$crates_repo/other.txt" \
        || ! git -C "$crates_repo" add other.txt \
        || ! git -C "$crates_repo" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm crates-same; then
        fail "cannot create the crates-identical fixture commit"
    fi
    if ! crates_same=$(git -C "$crates_repo" rev-parse HEAD); then
        fail "cannot resolve the crates-identical fixture commit"
    fi
    if ! printf 'crate v2\n' > "$crates_repo/crates/lib.rs" \
        || ! git -C "$crates_repo" add crates/lib.rs \
        || ! git -C "$crates_repo" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm crates-v2; then
        fail "cannot create the crates-drift fixture commit"
    fi
    if ! crates_v2=$(git -C "$crates_repo" rev-parse HEAD); then
        fail "cannot resolve the crates-drift fixture commit"
    fi
    if ! git -C "$crates_repo" rm -q -r crates \
        || ! printf 'crates as a file\n' > "$crates_repo/crates" \
        || ! git -C "$crates_repo" add crates \
        || ! git -C "$crates_repo" -c user.name=selftest -c user.email=selftest@invalid \
            -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm crates-blob; then
        fail "cannot create the crates-blob fixture commit"
    fi
    if ! crates_blob=$(git -C "$crates_repo" rev-parse HEAD); then
        fail "cannot resolve the crates-blob fixture commit"
    fi
    sha_a="1111111111111111111111111111111111111111"
    sha_b="2222222222222222222222222222222222222222"

    # shellcheck disable=SC2016
    st_write_readme_fixture() {
        {
            printf '| Scanned `crates/` source | `repo` | `%s` |\n' "$2"
            printf '| Extractor and redaction policy | `repo` | `%s` |\n' "$3"
            printf '| Reproduction harness + generated artifacts | `repo` | `%s` |\n' "$4"
            printf 'git -C /path/to/loom-lattice-habitat checkout \\\n  %s\n' "$5"
            printf 'git -C /path/to/habitat-graph checkout \\\n  %s\n' "$6"
        } > "$1"
    }

    st_write_readme_fixture "$fixture_dir/stage/readme-consistent.md" \
        "$SOURCE_SHA" "$EXTRACTOR_SHA" "$sha_a" "$sha_a" "$EXTRACTOR_SHA"
    st_write_readme_fixture "$fixture_dir/stage/readme-stale-checkout.md" \
        "$SOURCE_SHA" "$EXTRACTOR_SHA" "$sha_a" "$sha_b" "$EXTRACTOR_SHA"
    st_write_readme_fixture "$fixture_dir/stage/readme-wrong-source.md" \
        "$sha_b" "$EXTRACTOR_SHA" "$sha_a" "$sha_a" "$EXTRACTOR_SHA"
    st_write_readme_fixture "$fixture_dir/stage/readme-wrong-extractor-checkout.md" \
        "$SOURCE_SHA" "$EXTRACTOR_SHA" "$sha_a" "$sha_a" "$sha_b"
    st_write_readme_fixture "$fixture_dir/stage/readme-missing-checkout.md" \
        "$SOURCE_SHA" "$EXTRACTOR_SHA" "$sha_a" "" "$EXTRACTOR_SHA"
    st_write_readme_fixture "$fixture_dir/stage/readme-ambiguous.md" \
        "$SOURCE_SHA" "$EXTRACTOR_SHA" "$sha_a" "$sha_a" "$EXTRACTOR_SHA"
    # shellcheck disable=SC2016
    printf '| Reproduction harness + generated artifacts | `repo` | `%s` |\n' "$sha_b" \
        >> "$fixture_dir/stage/readme-ambiguous.md"
    printf '{"b":2,"a":1}\n' > "$fixture_dir/receipt-committed.json"
    printf '{\n  "a": 1,\n  "b": 2\n}\n' > "$fixture_dir/receipt-fresh.json"
    printf '{"a":1,"b":3}\n' > "$fixture_dir/receipt-drifted.json"
    printf 'not json\n' > "$fixture_dir/receipt-invalid.json"
    printf '42\n' > "$fixture_dir/receipt-scalar.json"
    if ! ln -s receipt-committed.json "$fixture_dir/receipt-symlink.json"; then
        fail "cannot create self-test symlink fixture"
    fi

    st_expect_fail "empty count comparison must fail closed" check_count "fixture count" "" 6
    st_expect_fail "non-numeric count comparison must fail closed" check_count "fixture count" "10a" 6
    st_expect_fail "negative count comparison must fail closed" check_count "fixture count" "-6" 6
    st_expect_fail "mismatched count must fail" check_count "fixture count" 5 6
    st_expect_pass "matching count must pass" check_count "fixture count" 6 6

    st_expect_fail "empty digest must fail closed" require_sha256 "fixture digest" ""
    st_expect_fail "malformed digest must fail closed" require_sha256 "fixture digest" "zz15c8f4"
    st_expect_fail "truncated digest must fail closed" require_sha256 "fixture digest" "ae15c8f4"
    st_expect_pass "valid digest must pass" require_sha256 "fixture digest" \
        "ae15c8f4b33f0b93f87bc63bd5b770f4a206af7c1fc9371aae5fbca9add3c1e5"

    st_expect_count "marker occurrences count per match, not per line" 2 \
        count_matches_in_file '[REDACTED:api_key]' "$fixture_dir/clean/marked.txt"
    st_expect_count "zero marker occurrences count as 0" 0 \
        count_matches_in_file '[REDACTED:api_key]' "$fixture_dir/clean/note.md"
    st_expect_fail "marker scan on a missing file must fail" \
        count_matches_in_file '[REDACTED:api_key]' "$fixture_dir/absent.txt"

    if ! line_count=$(printf 'REDACTED_api_key_n1.md\nREDACTED_api_key_n2.md\n' \
        | count_lines_matching '^REDACTED_api_key_n[0-9]+\.md$') || test "$line_count" != 2; then
        printf 'self-test FAIL (wrong count): matching filename lines must be counted\n' >&2
        failures=$((failures + 1))
    fi
    if ! line_count=$(printf 'other.md\n' \
        | count_lines_matching '^REDACTED_api_key_n[0-9]+\.md$') || test "$line_count" != 0; then
        printf 'self-test FAIL (guard fell open): zero matching filename lines must count as 0\n' >&2
        failures=$((failures + 1))
    fi

    st_expect_fail "raw label in hidden file content must fail" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/content-leak"
    st_expect_pass "clean tree content scan must pass" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/clean"
    st_expect_fail "content scan of a missing path must fail" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/absent-dir"

    st_expect_fail "raw label in a report artifact must fail" \
        assert_label_absent_in_content leaky_raw_label \
        "$fixture_dir/clean/note.md" "$fixture_dir/report-leak/GRAPH_REPORT.md"

    st_expect_fail "raw label hidden behind a NUL byte must fail" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/nul-leak"

    RIPGREP_CONFIG_PATH="$fixture_dir/hostile-rg-config" st_expect_fail \
        "hostile ripgrep config must not hide a markdown report leak" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/report-leak"
    RIPGREP_CONFIG_PATH="$fixture_dir/hostile-rg-config" st_expect_fail \
        "hostile ripgrep config must not hide a vault content leak" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/nul-leak"
    RIPGREP_CONFIG_PATH="$fixture_dir/hostile-rg-config" st_expect_pass \
        "clean tree content scan must pass under a hostile ripgrep config" \
        assert_label_absent_in_content leaky_raw_label "$fixture_dir/clean"
    RIPGREP_CONFIG_PATH="$fixture_dir/hostile-rg-config" st_expect_count \
        "hostile ripgrep config must not alter marker counts" 2 \
        count_matches_in_file '[REDACTED:api_key]' "$fixture_dir/clean/marked.txt"
    if ! line_count=$(printf 'REDACTED_api_key_n1.md\nREDACTED_api_key_n2.md\n' \
        | RIPGREP_CONFIG_PATH="$fixture_dir/hostile-rg-config" \
            count_lines_matching '^REDACTED_api_key_n[0-9]+\.md$') || test "$line_count" != 2; then
        printf 'self-test FAIL (guard fell open): hostile ripgrep config must not alter filename-line counts\n' >&2
        failures=$((failures + 1))
    fi

    st_expect_fail "raw label in a filename must fail" \
        assert_label_absent_in_filenames leaky_raw_label "$fixture_dir/name-leak"
    st_expect_pass "clean tree filename scan must pass" \
        assert_label_absent_in_filenames leaky_raw_label "$fixture_dir/clean"
    st_expect_fail "filename scan of a missing path must fail" \
        assert_label_absent_in_filenames leaky_raw_label "$fixture_dir/absent-dir"

    expected_order=$(printf '%s\n' "./UPPER.md" "./_underscore.md" "./lower.md")
    if ! manifest_order=$(vault_tree_manifest "$fixture_dir/collate" ".collate-lock" \
        | awk '{print $2}') || test "$manifest_order" != "$expected_order"; then
        printf 'self-test FAIL (locale leak): vault manifest must sort by byte value\n' >&2
        failures=$((failures + 1))
    fi
    if test "$(vault_tree_manifest "$fixture_dir/collate" ".collate-lock")" \
        != "$(LC_ALL=C vault_tree_manifest "$fixture_dir/collate" ".collate-lock")"; then
        printf 'self-test FAIL (locale leak): vault manifest must not depend on caller locale\n' >&2
        failures=$((failures + 1))
    fi
    st_expect_fail "vault manifest of a missing path must fail" \
        vault_tree_manifest "$fixture_dir/absent-dir" ".collate-lock"

    st_expect_fail "untracked hidden configuration must fail despite global excludes" \
        assert_no_untracked "$fixture_dir/repo-dirty" "fixture worktree"
    st_expect_fail "globally excluded untracked source must still fail" \
        assert_no_untracked "$fixture_dir/repo-global-hidden" "fixture worktree"
    st_expect_fail "tracked ignore rules must not hide build-control files" \
        assert_no_untracked "$fixture_dir/repo-ignored-control" "fixture worktree"
    st_expect_fail "self-hiding untracked ignore file must fail" \
        assert_no_untracked "$fixture_dir/repo-selfhide" "fixture worktree"
    st_expect_pass "in-tree-ignored build outputs must pass" \
        assert_no_untracked "$fixture_dir/repo-build-output" "fixture worktree"
    st_expect_pass "fully tracked repository must pass" \
        assert_no_untracked "$fixture_dir/repo-clean" "fixture worktree"
    st_expect_fail "untracked enumeration outside a repository must fail" \
        assert_no_untracked "$fixture_dir/clean" "fixture worktree"

    RUSTFLAGS=injected \
        CARGO_ENCODED_RUSTFLAGS=injected \
        CARGO_BUILD_RUSTFLAGS=injected \
        RUSTC_WRAPPER=injected \
        RUSTC_WORKSPACE_WRAPPER=injected \
        RUSTC=injected \
        CARGO_BUILD_RUSTC=injected \
        RUSTUP_TOOLCHAIN=injected \
        RUSTC_BOOTSTRAP=injected \
        CARGO_BUILD_TARGET=injected \
        CARGO_PROFILE_RELEASE_LTO=injected \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=injected \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=injected \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=injected \
        st_expect_pass "build-mutating Rust environment must be removed" \
        run_clean_build_env sh -c \
        "test -z \"\${RUSTFLAGS+x}\${CARGO_ENCODED_RUSTFLAGS+x}\${CARGO_BUILD_RUSTFLAGS+x}\${RUSTC_WRAPPER+x}\${RUSTC_WORKSPACE_WRAPPER+x}\${RUSTC+x}\${CARGO_BUILD_RUSTC+x}\${RUSTUP_TOOLCHAIN+x}\${RUSTC_BOOTSTRAP+x}\${CARGO_BUILD_TARGET+x}\${CARGO_PROFILE_RELEASE_LTO+x}\${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS+x}\${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER+x}\${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER+x}\""

    st_expect_fail "hostile ancestor cargo config must fail" \
        assert_no_ambient_cargo_config "$fixture_dir/ambient/parent-config/repo" \
        "$fixture_dir/ambient/cargo-home-clean"
    st_expect_fail "hostile ancestor toolchain pin must fail" \
        assert_no_ambient_cargo_config "$fixture_dir/ambient/parent-toolchain/repo" \
        "$fixture_dir/ambient/cargo-home-clean"
    st_expect_fail "cargo home configuration must fail" \
        assert_no_ambient_cargo_config "$fixture_dir/clean" "$fixture_dir/ambient/cargo-home-toml"
    st_expect_fail "legacy cargo home configuration must fail" \
        assert_no_ambient_cargo_config "$fixture_dir/clean" "$fixture_dir/ambient/cargo-home-legacy"
    st_expect_fail "ambient-config scan of a missing build root must fail" \
        assert_no_ambient_cargo_config "$fixture_dir/absent-dir" "$fixture_dir/ambient/cargo-home-clean"
    st_expect_pass "clean staged build context must pass" \
        assert_no_ambient_cargo_config "$fixture_dir/clean" "$fixture_dir/ambient/cargo-home-clean"

    st_expect_pass "no rustup overrides must pass" \
        assert_no_rustup_override_governs "$fixture_dir/clean" "no overrides"
    st_expect_fail "empty rustup override output must fail closed" \
        assert_no_rustup_override_governs "$fixture_dir/clean" ""
    st_expect_fail "unstructured rustup override output must fail closed" \
        assert_no_rustup_override_governs "$fixture_dir/clean" "overrides are listed elsewhere now"
    st_expect_fail "rustup override on an ancestor of the build root must fail" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%s\t%s' "$fixture_dir" '1.95.0-x86_64-unknown-linux-gnu')"
    st_expect_fail "padded rustup override on the build root itself must fail" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%-60s\t%s' "$fixture_dir/clean" '1.95.0-x86_64-unknown-linux-gnu')"
    st_expect_fail "rustup override reaching the build root through a symlink must fail" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%s\t%s' "$fixture_dir/clean-link" 'stable-x86_64-unknown-linux-gnu')"
    st_expect_fail "a governing rustup override among unrelated entries must fail" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%s\t%s\n%s\t%s' "$fixture_dir/collate" 'stable-x86_64-unknown-linux-gnu' \
            "$fixture_dir" 'stable-x86_64-unknown-linux-gnu')"
    st_expect_pass "rustup override on an unrelated directory must pass" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%s\t%s' "$fixture_dir/collate" 'stable-x86_64-unknown-linux-gnu')"
    st_expect_pass "rustup override on a nonexistent directory must pass" \
        assert_no_rustup_override_governs "$fixture_dir/clean" \
        "$(printf '%s\t%s' "$fixture_dir/absent-dir" 'stable-x86_64-unknown-linux-gnu')"
    st_expect_fail "rustup override validation of a missing build root must fail" \
        assert_no_rustup_override_governs "$fixture_dir/absent-dir" "no overrides"

    st_expect_pass "hostile origin info/attributes must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-info" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-info/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): origin info/attributes altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    if ! cmp -s "$fixture_dir/stage/dest-info/forced.log" "$fixture_dir/stage/expected-forced.log"; then
        printf 'self-test FAIL (staging drift): tracked-but-ignored staged file is missing or altered\n' >&2
        failures=$((failures + 1))
    fi
    GIT_CONFIG_GLOBAL="$fixture_dir/stage/hostile-gitconfig" \
        XDG_CONFIG_HOME="$fixture_dir/stage/hostile-xdg" \
        st_expect_pass "hostile global git attributes must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-global" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-global/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): global git attributes altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=true \
        st_expect_pass "hostile environment-injected git config must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-env-count" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-env-count/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): environment-injected git config altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    GIT_CONFIG_PARAMETERS="'core.autocrlf'='true'" \
        st_expect_pass "hostile GIT_CONFIG_PARAMETERS must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-env-params" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-env-params/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): GIT_CONFIG_PARAMETERS altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    GIT_ATTR_SOURCE="$stage_hostile_attr_tree" \
        st_expect_pass "hostile GIT_ATTR_SOURCE must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-attr-source" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-attr-source/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): GIT_ATTR_SOURCE altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    GIT_CONFIG_GLOBAL="$fixture_dir/stage/hostile-filter-gitconfig" \
        st_expect_pass "hostile smudge/clean source filter must not alter staged bytes" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-filter" "$stage_head" \
        "fixture staged tree"
    if ! cmp -s "$fixture_dir/stage/dest-filter/tracked.txt" "$fixture_dir/stage/expected-tracked.txt"; then
        printf 'self-test FAIL (staging drift): a smudge/clean source filter altered staged bytes\n' >&2
        failures=$((failures + 1))
    fi
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=true \
        GIT_CONFIG_PARAMETERS="'core.autocrlf'='true'" \
        st_expect_fail "isolated git must drop environment-injected configuration" \
        run_isolated_git -C "$fixture_dir/repo-clean" config --get core.autocrlf
    st_expect_fail "isolated git must suppress the system attributes file" \
        run_isolated_git var GIT_ATTR_SYSTEM
    if env -u GIT_ATTR_NOSYSTEM git var -l 2>/dev/null | run_rg -q -e '^GIT_ATTR_SYSTEM='; then
        st_expect_pass "system attributes must resolve outside the isolated wrapper" \
            env -u GIT_ATTR_NOSYSTEM git var GIT_ATTR_SYSTEM
    else
        printf 'self-test: skipping the GIT_ATTR_SYSTEM positive control (unsupported by this git)\n'
    fi
    st_expect_pass "staging a commit reachable only from a detached origin HEAD must pass" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-detached" \
        "$stage_detached" "fixture staged tree"
    if ! printf 'forced tampered\n' > "$fixture_dir/stage/dest-detached/forced.log"; then
        fail "cannot tamper the tracked-but-ignored staged fixture"
    fi
    st_expect_fail "tampered tracked-but-ignored staged content must fail" \
        assert_staged_tree_matches "$fixture_dir/stage/dest-detached" "$stage_detached" \
        "fixture staged tree"
    if ! rm -f -- "$fixture_dir/stage/dest-detached/forced.log"; then
        fail "cannot remove the tracked-but-ignored staged fixture"
    fi
    st_expect_fail "deleted tracked-but-ignored staged file must fail" \
        assert_staged_tree_matches "$fixture_dir/stage/dest-detached" "$stage_detached" \
        "fixture staged tree"
    st_expect_fail "staged HEAD drift must fail" \
        assert_staged_tree_matches "$fixture_dir/stage/dest-info" "$stage_prev" "fixture staged tree"
    if ! printf 'tampered\n' > "$fixture_dir/stage/dest-info/tracked.txt"; then
        fail "cannot tamper the staged fixture tree"
    fi
    st_expect_fail "staged content tampering must fail" \
        assert_staged_tree_matches "$fixture_dir/stage/dest-info" "$stage_head" "fixture staged tree"
    if ! printf 'injected\n' > "$fixture_dir/stage/dest-global/injected.txt"; then
        fail "cannot inject an untracked file into the staged fixture tree"
    fi
    st_expect_fail "an untracked file injected into the staged tree must fail" \
        assert_staged_tree_matches "$fixture_dir/stage/dest-global" "$stage_head" "fixture staged tree"
    st_expect_fail "staging an unknown commit must fail" \
        stage_pinned_commit "$stage_src" "$fixture_dir/stage/dest-unknown" \
        "0123456789abcdef0123456789abcdef01234567" "fixture staged tree"
    st_expect_fail "staging into a non-empty destination must fail" \
        stage_pinned_commit "$stage_src" "$fixture_dir/clean" "$stage_head" \
        "fixture staged tree"
    st_expect_fail "staging from a non-repository must fail" \
        stage_pinned_commit "$fixture_dir/collate" "$fixture_dir/stage/dest-norepo" \
        "$stage_head" "fixture staged tree"

    st_expect_pass "consistent README pins must pass" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-consistent.md"
    st_expect_fail "stale README checkout pin must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-stale-checkout.md"
    st_expect_fail "README source pin drift must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-wrong-source.md"
    st_expect_fail "README extractor checkout drift must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-wrong-extractor-checkout.md"
    st_expect_fail "README without a parseable harness checkout must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-missing-checkout.md"
    st_expect_fail "ambiguous README harness pins must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-ambiguous.md"
    st_expect_fail "missing README must fail" \
        assert_readme_pins_consistent "$fixture_dir/stage/readme-absent.md"
    st_expect_pass "repository README pins must be internally consistent" \
        assert_readme_pins_consistent "$repo_root/docs/graph/README.md"

    st_expect_pass "identical crates trees across revisions must pass" \
        assert_crates_tree_identity "$crates_repo" "$crates_same" "$crates_v1"
    st_expect_fail "drifted crates trees must fail" \
        assert_crates_tree_identity "$crates_repo" "$crates_v2" "$crates_v1"
    st_expect_fail "a checked-out revision without a crates tree must fail" \
        assert_crates_tree_identity "$crates_repo" "$crates_none" "$crates_v1"
    st_expect_fail "a pinned source without a crates tree must fail" \
        assert_crates_tree_identity "$crates_repo" "$crates_v1" "$crates_none"
    st_expect_fail "a non-tree crates object must fail" \
        assert_crates_tree_identity "$crates_repo" "$crates_blob" "$crates_v2"
    st_expect_fail "an unknown revision must fail crates identity" \
        assert_crates_tree_identity "$crates_repo" "$crates_v1" \
        "0123456789abcdef0123456789abcdef01234567"
    st_expect_fail "crates identity outside a repository must fail" \
        assert_crates_tree_identity "$fixture_dir/clean" HEAD HEAD

    if test "$(cd "$fixture_dir" && canonical_existing_directory clean)" \
        != "$(canonical_existing_directory "$fixture_dir/clean")"; then
        printf 'self-test FAIL (relative path): staging canonicalization must be CWD-independent\n' >&2
        failures=$((failures + 1))
    fi
    st_expect_fail "missing staging directory must not canonicalize" \
        canonical_existing_directory "$fixture_dir/absent-dir"

    st_expect_fail "missing receipt must be rejected" \
        validate_receipt_input "$fixture_dir/receipt-absent.json"
    st_expect_fail "directory receipt must be rejected" \
        validate_receipt_input "$fixture_dir"
    st_expect_fail "symlink receipt must be rejected" \
        validate_receipt_input "$fixture_dir/receipt-symlink.json"
    st_expect_fail "invalid JSON receipt must be rejected" \
        validate_receipt_input "$fixture_dir/receipt-invalid.json"
    st_expect_fail "non-object JSON receipt must be rejected" \
        validate_receipt_input "$fixture_dir/receipt-scalar.json"
    st_expect_pass "regular JSON object receipt must be accepted" \
        validate_receipt_input "$fixture_dir/receipt-committed.json"
    st_expect_pass "receipt comparison must canonicalize key order and whitespace" \
        assert_receipts_match "$fixture_dir/receipt-committed.json" "$fixture_dir/receipt-fresh.json"
    st_expect_fail "drifted receipt values must be rejected" \
        assert_receipts_match "$fixture_dir/receipt-committed.json" "$fixture_dir/receipt-drifted.json"

    rm -rf -- "$fixture_dir"

    if test "$failures" -ne 0; then
        fail "self-test found $failures fail-open regression(s)"
    fi
    printf 'self-test: all fail-closed guard regressions passed\n'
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
        --verify-against)
            if test "$#" -lt 2; then
                printf '%s\n' "error: --verify-against requires a receipt path" >&2
                exit 2
            fi
            verify_receipt=$2
            shift 2
            ;;
        --self-test)
            self_test=1
            shift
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

for required_tool in awk cargo cat cmp dirname env find git jq ln ls mkdir mktemp rg rm sh sha256sum sort stat wc xargs; do
    if ! command -v "$required_tool" >/dev/null 2>&1; then
        fail "required tool is missing from PATH: $required_tool"
    fi
done

if test "$self_test" -eq 1; then
    run_self_test
    exit 0
fi

if test -n "$verify_receipt"; then
    validate_receipt_input "$verify_receipt"
fi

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
assert_readme_pins_consistent "$repo_root/docs/graph/README.md"
assert_crates_tree_identity "$repo_root" HEAD "$SOURCE_SHA"

extractor_head=$(git -C "$extractor_repo" rev-parse HEAD 2>/dev/null)
if test "$extractor_head" != "$EXTRACTOR_SHA"; then
    fail "extractor HEAD is $extractor_head; expected $EXTRACTOR_SHA"
fi
if ! git -C "$extractor_repo" diff --quiet || ! git -C "$extractor_repo" diff --cached --quiet; then
    fail "extractor worktree must be clean"
fi
assert_no_untracked "$extractor_repo" "extractor worktree"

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
if ! staging=$(canonical_existing_directory "$staging"); then
    fail "cannot canonicalize staging directory"
fi

full_dir="$staging/full"
update_dir="$staging/update"
target_dir="$staging/cargo-target"
extractor_src="$staging/extractor-src"
loom_src="$staging/loom-src"
cargo_home="$staging/cargo-home"
if ! mkdir -p "$full_dir" "$update_dir" "$extractor_src" "$loom_src" "$cargo_home"; then
    fail "cannot create reproduction subdirectories"
fi

stage_pinned_commit "$extractor_repo" "$extractor_src" "$EXTRACTOR_SHA" \
    "staged extractor tree pinned to $EXTRACTOR_SHA"
stage_pinned_commit "$repo_root" "$loom_src" "$SOURCE_SHA" \
    "staged Loom source tree pinned to $SOURCE_SHA"
ambient_cargo_home="${CARGO_HOME:-${HOME:+$HOME/.cargo}}"
for cache_dir in registry git; do
    if test -n "$ambient_cargo_home" && test -d "$ambient_cargo_home/$cache_dir"; then
        if ! ln -s "$ambient_cargo_home/$cache_dir" "$cargo_home/$cache_dir"; then
            fail "cannot seed the harness cargo cache: $cache_dir"
        fi
    fi
done
assert_no_ambient_cargo_config "$extractor_src" "$cargo_home"
if command -v rustup >/dev/null 2>&1; then
    if ! rustup_override_list=$(run_clean_build_env rustup override list 2>/dev/null); then
        fail "cannot enumerate rustup directory overrides"
    fi
    assert_no_rustup_override_governs "$extractor_src" "$rustup_override_list"
    if ! (cd "$extractor_src" 2>/dev/null \
        && run_clean_build_env rustup show active-toolchain >/dev/null 2>&1); then
        fail "cannot resolve the active toolchain for the staged extractor build"
    fi
fi

printf 'building extractor %s\n' "$EXTRACTOR_SHA"
if ! (cd "$extractor_src" && CARGO_HOME="$cargo_home" CARGO_TARGET_DIR="$target_dir" run_clean_build_env \
    cargo build --locked --release -p habitat-graph-cli); then
    fail "extractor release build failed"
fi
binary="$target_dir/release/habitat-graph"
if test ! -x "$binary"; then
    fail "extractor binary missing after build: $binary"
fi

printf 'extracting source %s\n' "$SOURCE_SHA"
if ! (cd "$loom_src" && "$binary" extract crates --out "$full_dir/docs" --vault "$full_dir/vault" --svg); then
    fail "full extraction failed"
fi
if ! (cd "$loom_src" && "$binary" update crates --out "$update_dir/docs"); then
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

check_count "node count" "$nodes" "$EXPECTED_NODES"
check_count "edge count" "$edges" "$EXPECTED_EDGES"
check_count "community count" "$communities" "$EXPECTED_COMMUNITIES"
check_count "input count" "$inputs" "$EXPECTED_INPUTS"
check_count "redaction count" "$redactions" "$EXPECTED_REDACTIONS"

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
    assert_label_absent_in_content "$raw_label" \
        "$full_dir/docs/graph.json" "$full_dir/docs/graph.html" "$full_dir/docs/graph.svg" \
        "$full_dir/docs/GRAPH_REPORT.md" "$full_dir/vault"
    assert_label_absent_in_filenames "$raw_label" "$full_dir/vault"
done

if ! svg_redactions=$(count_matches_in_file '[REDACTED:api_key]' "$full_dir/docs/graph.svg"); then
    fail "SVG redaction scan failed"
fi
check_count "SVG redaction count" "$svg_redactions" "$EXPECTED_REDACTIONS"

if ! vault_redaction_files=$(find "$full_dir/vault" -maxdepth 1 -type f -printf '%f\n' \
    | count_lines_matching '^REDACTED_api_key_n[0-9]+\.md$'); then
    fail "vault redaction filename scan failed"
fi
check_count "vault redaction filename count" "$vault_redaction_files" "$EXPECTED_REDACTIONS"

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
if ! vault_tree_manifest "$full_dir/vault" "$EXPECTED_VAULT_LOCK" > "$full_dir/vault.sha256"; then
    fail "vault tree hash generation failed"
fi
vault_files=$(wc -l < "$full_dir/vault.sha256")
check_count "public vault file count" "$vault_files" "$EXPECTED_VAULT_FILES"

if ! (
    cd "$full_dir/docs" || exit 1
    sha256sum graph.json GRAPH_REPORT.md graph.html graph.svg
) > "$full_dir/artifacts.sha256"; then
    fail "artifact hash generation failed"
fi
if ! manifest_fingerprint=$(jq -ceS '.manifest' "$update_dir/docs/.habitat-graph-state.json" \
    | sha256sum | awk '{print $1}'; exit "${PIPESTATUS[0]}"); then
    fail "manifest fingerprint extraction failed"
fi
require_sha256 "manifest fingerprint" "$manifest_fingerprint"
if ! vault_fingerprint=$(sha256sum "$full_dir/vault.sha256" \
    | awk '{print $1}'; exit "${PIPESTATUS[0]}"); then
    fail "vault fingerprint computation failed"
fi
require_sha256 "vault fingerprint" "$vault_fingerprint"
sidecar_mode=$(stat -c '%a' "$update_dir/docs/.habitat-graph-state.json")
if test "$sidecar_mode" != "600"; then
    fail "incremental sidecar mode $sidecar_mode != 600"
fi

if ! artifact_json=$(awk '{printf "%s\"%s\":\"%s\"", sep, $2, $1; sep=","}' "$full_dir/artifacts.sha256") \
    || test -z "$artifact_json"; then
    fail "artifact hash table extraction failed"
fi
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

if test -n "$verify_receipt"; then
    assert_receipts_match "$verify_receipt" "$staging/receipt.json"
    printf 'receipt-verified: fresh receipt matches %s\n' "$verify_receipt"
fi

printf 'PASS: %s nodes / %s edges / %s communities; %s inputs; %s redactions\n' \
    "$nodes" "$edges" "$communities" "$inputs" "$redactions"
printf 'receipt: %s\n' "$staging/receipt.json"
printf 'artifacts: %s\n' "$full_dir/docs"
printf 'vault: %s\n' "$full_dir/vault"
