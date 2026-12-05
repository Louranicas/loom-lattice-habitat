# Zenguard ll-ultramap hardening receipt — 2026-07-12

## Verdict

**PARTIAL / fail-closed; not independently security-green.**

The scoped implementation and Rust gates are green, and every HIGH/MEDIUM defect raised by the completed independent review rounds was remediated. A final fresh-context review could not run because the independent SOL review service exhausted its usage allowance. Deep-Diff-Forge is `available_dirty`, so GATE-20 is not green. The repository audit correctly exits 2 because the pre-existing working-tree `Cargo.toml` differs from pinned HEAD. No deploy, restart, push, ship, factory authorization, exploit execution, secret read, or external scan occurred.

## Scope

Hardened production files:

- `crates/ll-ultramap/src/repo.rs`
- `crates/ll-ultramap/src/extract/code.rs`
- `crates/ll-ultramap/src/extract/receipt.rs`
- `crates/ll-ultramap/src/extract/just.rs`
- `crates/ll-ultramap/src/extract/runbook.rs`
- `crates/ll-ultramap/src/extract/census.rs`
- `crates/ll-cli/src/cmd/ultramap.rs`

The two pre-existing ORAC modifications were not touched.

## Controls landed

1. **Repository authority:** `RepoAt::discover` pins the actual canonical Git top level and one resolved commit (`repo.rs:458`).
2. **Typed object authority:** strict `ls-tree -z` parsing retains mode, object type, object ID, and path (`repo.rs:1726`). `read_blob_at_head` accepts only regular `100644`/`100755` blobs and refuses symlink/gitlink/object confusion (`repo.rs:622`).
3. **Strict Git grammar:** name-status requires terminal NUL, strict UTF-8/field arity, canonical A/M/D/T/Rnnn statuses, and an incremental 200,000-entry brake before retaining entry 200001 (`repo.rs:1611`).
4. **Child-process liveness:** stdout/stderr drain concurrently; overflow raises a shared signal and kills before wait/join (`repo.rs:1263`, `repo.rs:1459`).
5. **Pinned Code graph:** manifest, inventory, and Rust bytes come from pinned blobs (`code.rs:481`); hybrid `[workspace]` + `[package]` includes root member `.` (`code.rs:1699`).
6. **Pinned all-surface audit:** Just, Runbook, Receipt, and Census have committed-only extraction paths (`just.rs:130`, `runbook.rs:151`, `receipt.rs:702`, `census.rs:137`). Live `resolve` remains working-tree based; `audit` selects committed paths (`ll-cli/src/cmd/ultramap.rs:489`).
7. **Receipt integrity:** Receipt Code vocabulary is committed-only and propagates extraction failures (`receipt.rs:1774`); chain/head/edge decisions in committed mode consume only pinned documents. Aggregate limits are enforced before retention (`receipt.rs:968`).
8. **Runbook bounds:** committed aggregate file/byte limits precede parser/anchor insertion (`runbook.rs:328`).
9. **Census strictness:** `nodes` and `links` are required, duplicate numeric IDs fail closed, and absent fields cannot collapse to an empty graph (`census.rs:229-282`).
10. **Dirty-tree policy:** `verify_audit_snapshot` remains an intentional fail-closed operator-consistency barrier (`ll-cli/src/cmd/ultramap.rs:504`), while graph authority itself is pinned-object-only.

## Regression evidence

Focused regressions cover:

- nested repository discovery;
- arbitrary NUL-framed filenames and invalid UTF-8 refusal;
- canonical type-change parsing;
- incremental diff-entry refusal;
- pinned symlink-blob refusal;
- committed/live extraction parity and dirty-input immunity;
- hybrid workspace root-package inclusion;
- Receipt worktree deletion/injection invariance;
- Receipt/Runbook aggregate boundaries;
- duplicate and incomplete Census refusal;
- concurrent pipe overflow signaling;
- untracked Code/Runbook/Census exclusion from audit while live resolve still sees them.

Production scan over the seven scoped files found **0 `unsafe {` blocks, 0 `.unwrap()` calls, and 0 `.expect()` calls** before test modules (the sole textual Census `expect` is a compile-fail doctest).

## Raw gate evidence

All commands used `RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target`.

- `cargo check -p ll-ultramap -p ll-cli` — PASS
  `/tmp/zenguard-final-check.log` · SHA-256 `cdbe7eab668dbb8ccadf9b151827ecf0c954f515657ab997ba55df07fadfe9db`
- `cargo clippy -p ll-ultramap -p ll-cli -- -D warnings` — PASS
  `/tmp/zenguard-final-clippy.log` · SHA-256 `048afc3015666ee3a19c2b639f96c1e367cf2ead39f2747c19e8cbe815cd290e`
- `cargo clippy -p ll-ultramap -p ll-cli -- -D warnings -W clippy::pedantic` — PASS
  `/tmp/zenguard-final-pedantic.log` · SHA-256 `992bcd6f8e1f309b6e7f5858037c5db416d524ad9fbfe620e80446f918bb7a67`
- `cargo test -p ll-ultramap -p ll-cli --all-targets` — PASS
  ll-cli lib: 1268 pass / 1 ignored; ll-ultramap lib: 1653 pass / 6 ignored; additional targets: 13 + 32 + 20 + 25 + 13; freshness: 27; kill tests: 51 pass / 1 ignored.
  `/tmp/zenguard-final-all-targets-rerun.log` · SHA-256 `6b04b2b5c71434ada13dddc5600dce81607e9d808c5861bac7cc241f80cda93b`
- `cargo test -p ll-ultramap -p ll-cli --lib --release` — PASS
  ll-cli: 1268 pass / 1 ignored; ll-ultramap: 1653 pass / 6 ignored.
  `/tmp/zenguard-final-release.log` · SHA-256 `4b046909fe245d6478f2024df8cc05f5e80a68e0b43c89b7501520e3d93a62d1`
- `cargo test -p ll-ultramap -p ll-cli --doc` — PASS (10 ll-ultramap doctests).
- `cargo deny check advisories bans licenses sources` — PASS with duplicate-version warnings only.
- Real dirty-tree audit — expected BLOCK, exit 2: tracked `Cargo.toml` differs from pinned HEAD.
- Ephemeral clean-fixture audit — PASS, exit 0, `is_green: true`, 26,368 anchors, 11,980 checked edges, reciprocal, zero dangling anchors and zero tombstones. Fixture HEAD: `4c304ee9fbd9f5ba5fc3a97e9bc36f916506070f`. Evidence: `/tmp/zenguard-clean-audit.out` · SHA-256 `52f6916552d950312c841c78b4e5b3dc86ff83da42a8af4f24f2488ae6fbfcc5`; empty stderr SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; exit record SHA-256 `9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa`.

## Independent evidence

Completed fresh-context S-Loom review artifacts:

1. `/home/louranicas/claude-code-workspace/.pi/codex-harness/loom-clusters/sol56-s-loom-1783832594124.json`
   SHA-256 `721e6a3f05062f32c2b1ccca7d4d17341a25f48eda53ba655099f1b28e47e76b`
2. `/home/louranicas/claude-code-workspace/.pi/codex-harness/loom-clusters/sol56-s-loom-1783833535115.json`
   SHA-256 `cca7fccf896b31b6bcafd44573dee15066023c77ac913216813ba2f9d1211077`
3. `/home/louranicas/claude-code-workspace/.pi/codex-harness/loom-clusters/sol56-s-loom-1783834183730.json`
   SHA-256 `be401b942958947dc2bb1bfd1b6d4c5e2a7da95baf10ef8c92fc7555783d6057`

Each found concrete defects that were subsequently addressed. Final rerun artifact `sol56-s-loom-1783834476452.json` contains no review evidence because every lane hit the external usage limit; it is not a security seal.

## Outstanding gates / residuals

- **Independent final seal pending:** SOL review aborted on usage exhaustion; one read-only fleet Critic attempt timed out under provider rate limits and its lingering child was terminated; a later targeted Critic dispatch returned no review marker or surviving child process. None produced usable review evidence.
- **DDF pending:** engine state is `available_dirty` because its own repository has five pre-existing modified files. DDF successfully parsed and ranked the complete 1.2 MiB/8-file source patch with zero semantic fallbacks, but this is structural patch evidence, not an independent security verdict; do not represent GATE-20 as green.
- **Formatting pending:** stable `rustfmt --check` reports 16,512 lines of formatting differences across these pre-existing untracked files; broad formatting was deliberately not applied because it would create unrelated churn. Evidence: `/tmp/zenguard-rustfmt-check.log` · SHA-256 `306f3ab5980eccd9db9f87e058333b8dba06f5e21298a0d0f8fa607400a7b52e`.
- **Operational residual:** repository pathname identity can be replaced by a sufficiently privileged concurrent actor between separate Git invocations; object operations otherwise pin the commit and fail closed.
- **Conservative coverage residual:** root-package member `.` can over-include committed Rust outside Cargo target roots; this can add conservative graph content but does not admit mutable/untracked authority.
- **Real audit remains intentionally blocked** until pre-existing tracked ULTRAMAP input changes are committed or restored.

No final security-green claim is made until the independent seal and DDF cleanliness gate are satisfied.
