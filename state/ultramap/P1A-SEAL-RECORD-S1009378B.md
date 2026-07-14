# P1-A SEAL RECORD — SurfaceExtractor → SnapshotSource seam reroute (S1009378-B, 2026-07-15)

> P1-A COMPLETE: all five Versioned extractors now read through the `SnapshotSource` seam.
> Branch `docs/habitat-graph-coverage-20260711`, local-unpushed (push = Luke @ 0.A door).
> Back to: `state/ultramap/P1-BUILD-PLAN-S1009378B.md` · `CLAUDE.local.md` §10 · register A7.

## The five commits (each main-loop re-gated `--all-targets`, freeze COHERENT)

| Commit | Scope | Gate at commit |
|---|---|---|
| `f80685e` | **census** → core(WorkTreeSource/HeadSource) + 10 INV tests + relative-path pin | lib 1978/0 · kill_test 51/0 |
| `dd7605a` | **just** → seam; generation-token HEAD read left orthogonal | lib 1991/0 · kill_test 51/0 |
| `7b8cb86` | **runbook + receipt** → seam (first `enumerate` consumers) + **fdio cleanup** (deleted `map_fdio_err` + `FdIoError::is_not_found`, both genuinely orphaned, + their tests) | lib 2003/0 · kill_test 51/0 |
| `7eb98e0` | **code** live path → seam via new `enumerate_pruned`; committed path UNCHANGED (keeps F2b `MAX_MEMBER_MATCH_OPS`) | lib 2028/0 · kill_test 51/0 |

(NG-1 primitive `88b9760` precedes the tranche.)

## What P1-A is (and is NOT)

Productization, not a security fix: the committed audit was ALREADY hermetic (reads pinned-commit
objects). The reroute factors `extract()`(worktree) + `extract_committed()`(committed) through one
`source: &dyn SnapshotSource` — `WorkTreeSource` (fd-relative, `O_NOFOLLOW`, refuses symlinks) vs
`HeadSource` (`git cat-file`/`ls-tree` at pinned HEAD). Sealed trait + audit call site byte-unchanged.

**Two hard-won findings, both handled without hacking:**
1. **The reroute is crate-wide.** Each extractor is the last caller of some shared `fdio` helper; a
   per-file lease cannot delete the orphan. The first runbook coder correctly REVERTED rather than edit
   out-of-lease files. A wide lease (extractor + `extract/mod.rs` + `fdio.rs`) resolved it.
2. **The `--lib` gate misses `kill_test`.** A first code.rs conversion passed `--lib` but broke
   `kill_test` (a separate `--test` target): `extract()` over the real repo hit a gitignored `target/`
   symlink because the seam's recursive `enumerate` refuses symlinks with no skip-list. The FAIL judge
   caught it; code.rs was reverted and redone with `enumerate_pruned` (prunes build dirs by NAME before
   any open) + a gate mandating `--all-targets` incl `kill_test`. Committed-audit path was never affected.

## Verification — three independent layers

- **Same-family forge judges** per step (architect → coder → tester + security + claim-verifier). The
  code.rs FAIL judge independently reproduced the regression (revert → kill_test 51/0; with change → 17/51).
- **Main-loop `--all-targets` re-gate** at every commit (check/clippy -D/pedantic/test, `${PIPESTATUS[0]}`),
  incl `kill_test` — the target that catches the live-path regression class. Frozen grader (`audit.rs`
  `97eb4d6c`, `gate-ultramap.sh` `5ae86f79`) + oracles byte-unchanged throughout; `ultramap-freeze-check`
  COHERENT before and after every commit.
- **Cross-family SHO (Grok / xAI, 2026-07-15): OVERALL PASS.** Read the actual tree; all 5 adversarial
  questions SOUND — (1) no worktree manipulation can change `extract_committed` (HeadSource git objects
  for 4; unchanged object-store logic for code; the residual `open_read_capability` is availability-DoS
  fail-closed, supplies no bytes); (2) name-pruning does not weaken symlink refusal outside pruned dirs;
  (3) the deleted ENOENT predicate/error-mapper were dead — the missing→`Ok(None)` policy lives on in
  `ReadCapability::resolve_dir`/`read_file`, `FdIoError::Io::kind` kept; (4) code's live/committed
  asymmetry is safe (audit federates `extract_committed`, not live); (5) no fail-open/silent-swallow that
  maps a permission/symlink/parse failure into a smaller "clean" committed extraction.
  Seat probed alive with a REASONING pre-probe first (seat-exhaustion scar).

## Disclosed fail-closed deltas (all production-unobservable — ll-cli passes absolute in-repo paths)

Live paths scoped-to-repo (out-of-repo/relative inputs refused, matching committed); runbook's
file/byte budget now shared live+committed; vanished-between-enumerate-and-read → uniform hard Io;
extension-named subdir ignored not UnsafeTarget-refused; code descent ceilings tightened (depth
256→64, breadth 1e6→2e5, seam limits). Every delta refuses-more, never admits-more.

## OPEN
- Push the five commits (+ P1-E below) — Luke @ 0.A door.
- P1-B (emit frame), P1-C (cache), P1-D (U-26) remain (see P1-BUILD-PLAN). P1-E grader = next.
