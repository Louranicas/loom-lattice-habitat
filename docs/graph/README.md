# Habitat graph artifacts

Machine-extracted symbol graph of the Loom Lattice Rust workspace. These files are generated
outputs: do not hand-edit them. The canonical command below builds the exact extractor, performs the
public-output redaction policy inside that binary, runs both full and incremental pipelines, and
fails unless their core artifacts are byte-identical.

## Pinned provenance

The revisions have distinct roles and must not be conflated:

| Role | Repository | Revision |
|---|---|---|
| Scanned `crates/` source | `Louranicas/loom-lattice-habitat` | `17570d5c3c1f6f867cdd3e81e3a17143565067cc` |
| Extractor and redaction policy | `Louranicas/habitat-graph` | `4479bbd0a26812953d33101ba24587e464bbf104` |
| Reproduction harness + generated artifacts | `Louranicas/loom-lattice-habitat` | `5bd9d1b8011b32ff7b115ffe87dc5a3533815df1` |
| Machine receipt | this directory | `reproduction-receipt.json` |

The reproduction revision is later than the source revision, but its `crates/` tree is byte-identical
to source `17570d5…`; the harness enforces that identity at the git object level, failing closed
before staging unless the checked-out revision's `crates` tree object equals `17570d5…:crates` —
no caller-worktree bytes are read for the comparison. The harness never scans caller-worktree
bytes for extraction either: it stages a
configuration-isolated clone of source commit `17570d5…`, checked out detached inside the staging
area and verified to hash to that commit's exact tree, and runs both extraction pipelines against
that staged tree, so worktree drift, verifier git configuration, and attribute-driven smudge/clean
filters cannot change what the extractor reads. The extractor worktree must match
`4479bbd…` exactly: tracked modifications, staged changes, and untracked files (including hidden
configuration such as `.cargo/config.toml`) are all rejected before the pinned build runs.
Untracked classification honors only in-tree `.gitignore` rules — never the verifier's global
excludes or `.git/info/exclude` — and untracked build- or ignore-control files
(`.cargo/config*`, `rust-toolchain*`, `.gitignore`) are rejected even when an ignore rule
covers them. The pinned build itself compiles a configuration-isolated clone of extractor commit
`4479bbd…`, checked out detached inside the staging area and verified to hash to that commit's
exact tree, so extractor worktree state, repository-local attribute files, and verifier git
configuration cannot reach the compiler even if a worktree guard were bypassed.

The harness pin advances by a two-commit convention: the named reproduction revision is the commit
that last changed the harness script, generated artifacts, or receipt bytes, and the immediately
following documentation-only commit rewrites this table to name it. A pinned revision's own copy of
this README therefore always names the previous harness commit; resolve the pin from the newest
README on the branch, and expect the named commit to own script, artifact, or receipt bytes rather
than this file. The checkout command below always names the same revision as the table's harness
pin; the harness and its self-test fail closed if the two disagree.

## Canonical reproduction

Requirements: Linux with Bash and GNU coreutils/findutils, plus Git, jq, ripgrep, and the
repository-pinned Rust/Cargo toolchain. The scanned Loom source and the extractor are each staged
as a configuration-isolated local clone of their pinned commits, checked out detached inside the
staging area: git runs with system and
global configuration disabled (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_SYSTEM=/dev/null`,
`GIT_CONFIG_GLOBAL=/dev/null`), environment-injected configuration removed
(`GIT_CONFIG_PARAMETERS` plus `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*`),
system-wide and environment-selected attributes disabled (`GIT_ATTR_NOSYSTEM=1` with
`GIT_ATTR_SOURCE` removed), a neutral attributes file, and no hooks, so verifier git configuration
— file-based or environment-injected — and origin-repository attribute files cannot alter staged
bytes. Each staged checkout must hash to its pinned commit's exact tree before it is used; that
verification seeds its index from the pinned tree, so files the origin tracks despite its own
ignore rules stay represented while content, mode, deletion, and unexpected-file drift are all
rejected. The build uses a harness-owned `CARGO_HOME` (its `registry/` and `git/`
caches are seeded from the ambient cargo home) and the harness-owned absolute target directory.
Build-mutating Rust flag/wrapper environment variables are removed, and the harness fails closed
before `cargo build` runs if `.cargo/config*` or `rust-toolchain*` files exist in any ancestor of
the staged build root, if configuration files exist inside the harness cargo home, or if a rustup
directory override enumerated structurally from `rustup override list` governs the staged build
root (unparseable override output also fails closed). Every ripgrep scan disables user
configuration (`--no-config` with `RIPGREP_CONFIG_PATH` cleared), so verifier-level ripgrep
configuration cannot exclude files from the leak guards. Unsupported platforms and missing tools
fail closed.

Start from clean clones or clean worktrees at the pinned revisions:

```bash
git -C /path/to/loom-lattice-habitat checkout \
  5bd9d1b8011b32ff7b115ffe87dc5a3533815df1
git -C /path/to/habitat-graph checkout \
  4479bbd0a26812953d33101ba24587e464bbf104

cd /path/to/loom-lattice-habitat
./scripts/reproduce-habitat-graph.sh \
  --extractor-repo /path/to/habitat-graph \
  --staging /path/to/a/new-or-empty-staging-directory \
  --verify-against docs/graph/reproduction-receipt.json
```

The script does not overwrite this directory. It writes fresh outputs under
`<staging>/full/docs`, an exact generated vault under `<staging>/full/vault`, an independent update
under `<staging>/update`, a staged pinned build context under `<staging>/extractor-src`, a staged
pinned source tree under `<staging>/loom-src`, `<staging>/cargo-home`, and `<staging>/cargo-target`,
and a machine-readable `<staging>/receipt.json`. `--verify-against`
compares the fresh receipt against the committed receipt as canonicalized JSON and fails closed on
any drift; the comparison is read-only and rejects missing, non-regular-file, symlink, or invalid
JSON receipt inputs. Omit `--verify-against` when intentionally regenerating the artifacts.
`scripts/reproduce-habitat-graph.sh --self-test` runs bounded regressions of the harness's
fail-closed guards without building or extracting anything. Installation into a tracked branch is
a separate reviewed operation.

## Canonical receipt

- **10,636 nodes / 11,606 edges / 9,484 communities**.
- **334/334** Rust inputs in the incremental content-hash manifest.
- Manifest fingerprint: `0265de1441d6b9923ab9edc92458890870301b724708ea39af31486f222b0aa1`,
  defined reproducibly as `jq -cS '.manifest' .habitat-graph-state.json | sha256sum`.
- Obsidian projection: **10,636 node notes + `_MOC.md` + ownership manifest** (10,638 files);
  byte-sorted (`LC_ALL=C`) tree-manifest SHA-256
  `fa4c7d9663b1b0bbee088578be7eb161b4bcb129949afb3f4dc9fed2abbaf7a0`.
  The extractor's signed owner-only writer lock is verified separately and excluded from this
  public-artifact tree.
- Full and incremental `graph.json`, `GRAPH_REPORT.md`, and `graph.html` are byte-identical.
- `run_scan_cli` is owned by `crates/ll-gate/src/bin/scan.rs` and has `calls` edges to both
  `scan_paths` and `render_text`.

| Artifact | SHA-256 |
|---|---|
| `graph.json` | `8c8afefb87e2f57062d3e6469bad24deb30bfd1fb5be036468dc55236caf1c77` |
| `GRAPH_REPORT.md` | `b659c60f9728812008a692afd860ffd2b3d66af0f650bcbb2fa3e8cf930b4cb1` |
| `graph.html` | `20099cc6e0378973dfa15574861836e0f3c0b7f91705869f5ad3bc1bab9d88d6` |
| `graph.svg` | `ae15c8f4b33f0b93f87bc63bd5b770f4a206af7c1fc9371aae5fbca9add3c1e5` |

## Redaction contract

Six distinct `api_key`-pattern symbol labels retain their original content-addressed node IDs and
all topology, but every public projection renders their label as `[REDACTED:api_key]`. The shared
export guard is downstream of graph assembly and analysis, so redaction cannot collapse nodes,
renumber IDs, alter edges, or change communities. Retaining original content-addressed IDs is an
explicit topology requirement: this redaction removes raw public text but is not a cryptographic
anonymization boundary for low-entropy labels.

The harness requires:

- exactly six marker labels in `graph.json`;
- exactly six marker labels in `graph.svg`;
- exactly six ID-stable, filesystem-portable redacted node filenames in the generated vault;
- zero occurrences of the six raw labels in JSON, HTML, SVG, the Markdown report, vault
  filenames, or vault content, with binary-safe scanning that cannot skip NUL-prefixed content.

The extractor's own test suite additionally proves the canonical marker transform is idempotent,
including multi-tag markers; the shell harness does not re-verify that property.

`.habitat-graph-state.json` is an internal incremental cache rather than a public artifact. The
extractor writes it with mode `0600`; this repository ignores `docs/graph/.habitat-graph-state.json`.

## Coverage boundary

The extraction covers every Rust file under `crates/`, including all direct monitoring and
benchmark modules and every workspace package/binary operational surface. Generic names such as
`main`, `new`, and `start` are globally interned by unqualified label, so per-file ownership is not
claimed for duplicate generic labels. Binary behavior is represented by file-qualified operational
helpers, including `main → run_scan_cli → {scan_paths, render_text}` for `ll-gate-scan`.

Declaration-only files and non-workspace scripts can contribute an input-manifest record without
owning a surviving globally deduplicated node. Manifest coverage proves ingestion; qualified source
inspection remains authoritative for ambiguous relationships.
