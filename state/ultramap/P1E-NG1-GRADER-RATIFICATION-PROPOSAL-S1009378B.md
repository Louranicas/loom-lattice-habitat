# P1-E / E1 — NG-1 wire-vocabulary gate assertion: GRADER RATIFICATION PROPOSAL

> **Status: APPLIED — mechanism M2, 2026-07-15 (S1009378-B).** Luke @ 0.A ratified via
> the session's mechanism selection (the recommended M2). `assert_7` landed in
> `gates/gate-ultramap.sh` (sha256 `5ae86f79…` → `cc117655…`), re-pinned coherently in
> `bin/ultramap-freeze-check` (+ this doc); `just ultramap-freeze-check` = **COHERENT**
> after; the full gate re-ran **PASS** (receipt `GATE-ULTRAMAP-0012-pass`); and the guard
> was **negative-tested** (a renamed/removed ng1 test ⇒ 0 cases ⇒ BLOCK, while the real
> 4-test path passes). `audit.rs` remains `97eb4d6c…` (untouched, M2 needs only the gate).
> The mechanism analysis + re-freeze protocol below are retained as the ratification record.
>
> Authority chain: grill `ai_docs/ULTRAMAP_GRILL_RESOLUTIONS_R2_20260713.md` **r23**
> (the requirement) · `state/ultramap/RESUME-P1.md` §4 (freeze-amendment protocol) ·
> grill **r34** (mutation-quartet-first) · `state/ultramap/P1-BUILD-PLAN-S1009378B.md`
> Wave P1-E. Back to: `state/OUTSTANDING_TASKS_S1009377B.md` A7 · `CLAUDE.local.md` §10.

## 1. What is already done (autonomous, landed, durable)

The **mutation quartet is in place** — commit `88b9760` (gate-green 1963→1967,
freeze COHERENT), on branch `docs/habitat-graph-coverage-20260711`, **local-unpushed**
(push = Luke door):

- `resolve::freshness_wire_tag(&Freshness) -> &'static str` (resolve.rs:378) — the
  **wildcard-free** wire-tag map. Wildcard-free is load-bearing: a new `Freshness`
  variant fails to compile until it is given an explicit tag, so the emittable
  vocabulary can never silently grow past what the gate knows to check.
- `resolve::is_undifferentiated_all_clear_wire_tag(&str) -> bool` (resolve.rs:401) —
  the **NG-1 predicate the gate will call**: true iff the tag is the bare, un-sourced
  all-clear `"fresh"` (case-insensitive).
- `resolve::freshness::ng1_wire_vocabulary` test module (4 red-proof tests): proves
  no emittable variant is an undifferentiated all-clear, that `freshness_wire_tag`
  equals the serde tag, that the two all-clears (`FreshAtHead`/`FreshInWorkTree`) are
  source-qualified + distinct, and that the predicate would flag a reintroduced bare
  `Fresh`.
- `every_emittable_variant()` (resolve.rs:2866) — enumerates all 8 variants. **Currently
  test-scoped**; a chosen mechanism may promote it (see §3).

**Type level of NG-1 is closed** (grill r23 part a): bare `Fresh` is
type-unrepresentable; every all-clear is source-qualified. **What remains is r23 part b:
the GATE must machine-assert it.** That assertion changes the frozen grader — hence this
proposal.

## 2. The decision for Luke — the wiring MECHANISM

The property ("no bare `fresh` in the wire vocabulary") is **compile-time-static** — the
emittable set is fixed by the type system. Three faithful ways to make GATE-ULTRAMAP
assert it, in increasing blast radius:

| | Mechanism | Files touched | Grader files | Trade-off |
|---|---|---|---|---|
| **M2** ★rec | **Test-gated** | `gate-ultramap.sh` | 1 | Gate runs `cargo test -p ll-ultramap --lib resolve::tests::freshness::ng1_wire_vocabulary` and asserts it passes; missing/ignored/failing ⇒ BLOCKED (rc=2, fail-closed). Smallest surface; directly runs the landed quartet. Cost: the structural gate takes on a targeted test-run (a mild shift from "run the audit verb, never re-implement"). |
| **M1** | **Audit-summary field** | `resolve.rs` + `audit.rs` + `gate-ultramap.sh` | 2 | Promote `every_emittable_variant`+add `emittable_wire_vocabulary()` to `pub(crate)` in resolve.rs (gives `freshness_wire_tag` its first production caller, removing its `dead_code` allow); `AuditReport --json` gains `freshness_vocabulary: [tag…]`; gate parses it and asserts none is the all-clear via a shell mirror of the predicate. Most faithful to "wire vocabulary" — the check is a runtime-emitted, gate-parsed artifact. Cost: largest ratification surface; re-pin **two** grader shas. |
| **M3** | Static source-grep | `gate-ultramap.sh` | 1 | Gate greps resolve.rs serde attributes for a bare `"fresh"` rename tag. **Not recommended** — brittle, string-matches source, decoupled from the type system. |

**Recommendation: M2 (test-gated).** It is the minimal honest wiring: it asserts the
exact property by running the exact quartet test that already proves it, touches only one
grader file, and keeps `every_emittable_variant` test-scoped (no production dead code
added ahead of a consumer). Fail-closed is natural — if the test is deleted, renamed, or
`#[ignore]`d, the gate BLOCKs. Prefer M1 only if you want the vocabulary to become a
first-class field of the audit's honest `--json` output (an organ that reads the audit
then sees the vocabulary) and accept the two-grader-sha re-freeze.

## 3. Concrete change shape (for the recommended M2)

**`gates/gate-ultramap.sh`** — one new assertion block, placed AFTER the Goodhart guard
(kill_test md5, line ~153) and BEFORE the audit-verb run (line ~168), so a wire-vocabulary
regression BLOCKs before the structural audit even runs:

```sh
# ── assert 7 · NG-1: no bare "fresh" in the emittable wire vocabulary (grill r23) ──
# The property is compile-time-static; the crate's own red-proof test IS the check.
# A deleted / renamed / #[ignore]'d test ⇒ this BLOCKs (rc=2), never silently passes.
# Path is resolve::tests::freshness::ng1_wire_vocabulary (verified to select all 4
# tests; a substring filter, NOT --exact, which would select 0).
ng1_out="$(mktemp)"
if ! cargo test --quiet -p ll-ultramap --lib \
        resolve::tests::freshness::ng1_wire_vocabulary -- --nocapture \
        >"$ng1_out" 2>&1; then
    err="$(head -c 2000 "$ng1_out")"; rm -f "$ng1_out"
    fail_blocked "NG-1 wire-vocabulary assertion did not pass (grill r23) — $err"
fi
# Guard against the empty-run dodge: the test must actually have RUN, not be filtered to 0.
if ! grep -Eq 'test result: ok\. [1-9]' "$ng1_out"; then
    rm -f "$ng1_out"
    fail_blocked "NG-1 test matched 0 cases (renamed/ignored?) — an empty run is NOT a pass"
fi
rm -f "$ng1_out"
```

Plus one evidence line in the receipt array (after line 105):
`{kind: "assert_7_wire_vocabulary", value: "evaluated (NG-1: no undifferentiated all-clear)"},`

No `resolve.rs` / `audit.rs` change under M2. (M1's fuller diff — the resolve.rs
promotion + `AuditReport.freshness_vocabulary` field + the shell parse/assert — is
available on request if you pick M1.)

## 4. Re-freeze protocol (grill r34 · RESUME-P1 §4) — the ORDER is the safety

1. **Quartet first — already satisfied** (`88b9760`). The predicate the gate will call
   exists and is red-proof-tested before the grader references it.
2. Luke ratifies THIS mechanism (M2 or M1) — record the ruling (register + a one-line
   ratification note here).
3. Apply the chosen grader diff. Under M2 that is `gate-ultramap.sh` only.
4. **Re-pin the changed grader sha in the freeze ledger** in the *same* adjudicated
   change — `gate-ultramap.sh` `5ae86f79…` → new sha (M1 also re-pins `audit.rs`
   `97eb4d6c…`). This is the R-P0-3 precedent exactly ("gate-ultramap.sh CHANGED,
   ratified"): the ledger records the grader may change, but only on the record.
5. `just ultramap-freeze-check` must read **COHERENT** after — ledger, gate self-pin,
   and disk agree on the new sha.
6. Re-gate `--all-targets` + run the gate itself + re-run the cross-family SHO on the
   committed tree (a verdict does not cover code written after it).

**Goodhart guard holds throughout:** the grader is being amended by ratification, never by
the graded to pass itself. The kill_test.rs md5 (`bd534069…`) is untouched by M2.

## 5. Why this is the highest-leverage remaining P1 item

The committed-snapshot hermeticity is **already enforced** (audit reads immutable objects
at the pinned commit — see P1-BUILD-PLAN §8). NG-1's gate side is what makes that
existing honesty **machine-checkable at gate time**: it forecloses a future regression
that reintroduces an un-sourced "fresh" into what an organ consumes. Waves P1-A/B/C/D are
larger builds (extractor→seam reroute, frame emit, cache) that this plan explicitly scopes
to a *focused build session, not a tail-end sprint*; E1 is the one item already one
ratified diff from done.

---
*S1009378-B · authored on the committed tree at HEAD `88b9760`, freeze COHERENT. Push of
`88b9760` and ratification of this mechanism are both Luke @ 0.A doors.*
