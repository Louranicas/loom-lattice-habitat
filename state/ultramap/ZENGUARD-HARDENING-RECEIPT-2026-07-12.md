# Zenguard ll-ultramap hardening receipt — 2026-07-12

## Verdict

**IMPLEMENTATION + COMMITTED OPERATIONAL AUDIT SECURITY SEAL / broader campaign incomplete.**

After provider capacity returned on 2026-07-13, fresh cache-bypassed SOL review found and drove closure of all source-verified HIGH/MEDIUM implementation defects. Operator-ratified Policy A now resolves committed receipt supersession through exact typed raw links without deleting or relocating any authoritative receipt. A later outside-context review correctly found a normalized-hash representation collision; commit `f7d65d3` closed it by requiring supersession sources to verify in a raw-byte hash domain (exact Method A or local ordered Method C), never normalized Method B alone. The final four-lane review returned PASS/PROCEED with no unresolved HIGH/MEDIUM, and the real campaign-base audit exits 0 with `is_green=true`. Deep-Diff-Forge remains `available_dirty`, so GATE-20 and the broader campaign/deployment state are still not green. No deploy, restart, factory authorization, exploit execution, secret read, or external scan occurred.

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

Each found concrete defects that were subsequently addressed. The earlier artifact `sol56-s-loom-1783834476452.json` contains no review evidence because every lane hit the external usage limit; it is not a security seal.

Capacity-restored independent evidence:

4. Initial renewed review: `/home/louranicas/claude-code-workspace/.pi/codex-harness/loom-clusters/sol56-s-loom-1783932919023.json`
   SHA-256 `1d27d8e20e4060f1a957a5a7bbc32bb9063042500c6faa8baadd1291767efcc0` — **BLOCK**, identifying commit-typing/ancestry, receipt-integrity false-green, Git trace/deadline, and subprocess-amplification defects. One lane incorrectly missed the already-present committed Receipt extractor; source verification rejected that false positive while retaining the real integrity finding.
5. Post-remediation seal: `/home/louranicas/claude-code-workspace/.pi/codex-harness/loom-clusters/sol56-s-loom-1783934200946.json`
   SHA-256 `a84ffe0536df0710cf53564ccb3e258b33b87b40c54086ac74e6e0436f7eca18` — **SEAL**, five accepted lane digests, zero rejected, no unresolved HIGH/MEDIUM.

Post-seal local proof used `RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target`:

- check + strict Clippy + pedantic Clippy: PASS;
- all targets: ll-cli 1,294 pass / 1 ignored; ll-ultramap 1,932 pass / 6 ignored; additional suites 13 + 32 + 20 + 25 + 13; freshness 31; kill tests 51 pass / 1 ignored;
- log: `/tmp/zenguard-post-seal-all-targets-rerun.log`;
- the then-current coherent audit honestly exited 2 at the pre-Policy-A two-head `gate-ll-9` corpus.

## Policy A committed-authority closure — 2026-07-13

Final committed implementation lineage:

- `002c907ed5a1ae5e50dbb03abe16f3b0853fa840` — committed-only typed supersession reducer and byte-preserving spike authority-depth repair;
- `fa2bb99e90915705420548d8e1b0af402adc1b7f` — compact extension-chain hash support;
- `e0261c14c8019218d3ad60d9cdab64804641e2c3` — module-local ordered JSON parser, avoiding process-wide serialization drift;
- `f7d65d3a47423fe5e102101e279da84b5432f66f` — raw-byte binding for every authority-bearing supersession source.

Final evidence:

- Campaign-base audit (`5ceb80a` → `f7d65d3`): exit 0; `is_green=true`; reciprocal; 12,300 edges; 26,833 anchors; zero dangling, tombstones, churn, or red breaks. `/tmp/zenguard-policy-a-campaign-base-audit.json` · SHA-256 `b3834943a58c0b4aa5729d369036af4dd9e97268066398d533a3ca2e79a20565`; empty stderr SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; exit record SHA-256 `9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa`.
- Relevant ignored real-repository Policy A regression: PASS. `/tmp/zenguard-policy-a-raw-final-real.log` · SHA-256 `4961991b10c0a753ca99089359fe7054f03a5d5d309e715e7459657078d4d150`.
- ll-ultramap all targets: 1,954 pass / 6 ignored; freshness 31; kill 51 pass / 1 ignored. Log SHA-256 `3de2a21a6ad473dd95a165c33bf85ab14e077c2f43c6bf535f2164828f34081e`.
- ll-cli all targets: 1,294 pass / 1 ignored plus 13+32+20+25+13. Log SHA-256 `1ce9f985dcc4065549307d2cc4b2ca88123a77a70118404994a1bbd04b3b63aa`.
- Strict pedantic Clippy: PASS. Log SHA-256 `a34da8c144302173a3a52b54389df9c866a6bf677899337e8adc0ec24175e835`.
- Canonical fable corpus: PASS/58. Log SHA-256 `58e7426a9817b6dd1672bba5cde7ee0fd98a39f16dbd4552cf422014fd866cd5`.
- Spike selftest: 39/39; receipt suites 64+21. Log SHA-256 `6f7629702c3895baa7ce36ab214a8ecdf15b3e160742523b09dedc8747f5700f`.
- Initial post-implementation review: `sol56-s-loom-1783942133031.json` · SHA-256 `a2c57538431d200a119fd4fc018d59dfa57fa90a16f18eb20ad14805ca8ec39a` — **BLOCK/REVISE**, correctly finding the raw-link representation collision.
- Post-remediation review: `sol56-s-loom-1783942969262.json` · SHA-256 `249f3f852418a19ccb1b71f4e7db71c6273db562bfeccbbe15afa3d87487f331` — **PASS/PROCEED**, four accepted lane digests, zero rejected, no unresolved HIGH/MEDIUM.

Policy A affects only committed head candidacy. Live extraction remains unchanged. Every receipt remains in full duplicate/fork/hash/predecessor validation, and no authoritative receipt byte or path was relocated or deleted.

## Outstanding gates / residuals

- **Independent implementation seal complete:** the capacity-restored five-lane review unanimously sealed the remediation with no unresolved HIGH/MEDIUM; evidence is listed above.
- **DDF pending:** engine state is `available_dirty` because its own repository has five pre-existing modified files. DDF successfully parsed and ranked the complete 1.2 MiB/8-file source patch with zero semantic fallbacks, but this is structural patch evidence, not an independent security verdict; do not represent GATE-20 as green.
- **Formatting pending:** stable `rustfmt --check` reports 16,512 lines of formatting differences across these pre-existing untracked files; broad formatting was deliberately not applied because it would create unrelated churn. Evidence: `/tmp/zenguard-rustfmt-check.log` · SHA-256 `306f3ab5980eccd9db9f87e058333b8dba06f5e21298a0d0f8fa607400a7b52e`.
- **Operational residual:** repository pathname identity can be replaced by a sufficiently privileged concurrent actor between separate Git invocations; object operations otherwise pin the commit and fail closed.
- **Conservative coverage residual:** root-package member `.` can over-include committed Rust outside Cargo target roots; this can add conservative graph content but does not admit mutable/untracked authority.
- **Operational receipt authority:** Policy A is now ratified, implemented, independently sealed, and green on the real committed campaign-base audit. The earlier two-head refusal remains preserved as historical evidence; it is no longer an active operational block.
- **Publication:** scoped branch commits were pushed non-force and exact local/GitHub/GitLab refs were read back identical; the final read-back receipt is mirrored on external coordination surfaces to avoid self-referential commit hashing.

The implementation and committed ULTRAMAP operational audit are independently security-sealed. No full campaign/deployment-green claim is made while DDF GATE-20, the dirty external roster/harness baseline, PR landing, and operator activation remain unresolved.
