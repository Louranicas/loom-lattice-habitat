# P1-B SEAL RECORD — emit frame (habitat.map.frame.v1) — S1009378-B, 2026-07-15

> Cross-family adversarial SHO on the committed P1-B tree. Partner of `P1A-SEAL-RECORD-S1009378B.md`.
> Back to: `ai_docs/ULTRAMAP_P1BC_PLAN_S1009378B.md` · `meta-plans/PLAN_ultramap-p1bc_S1009378B.md` · `CLAUDE.local.md` §10 / MEMORY.md.

## Verdict: PASS — P1-B sealed. No core invariant refuted; one genuine defect found, fixed, regression-pinned, committed.

**Sealed tree:** llh `9897609` (branch `docs/habitat-graph-coverage-20260711`) = `ed4243e` (B0–B3) + the SHO fix. Freeze COHERENT.
**Reviewer:** Grok / xAI (cross-family; the only live cross-family seat — OpenAI seat quota-dead per the seat scar). Seat pre-confirmed live with a *reasoning* pre-probe (Serialize-vs-Deserialize compile question, answered correctly), not an echo — per `feedback_pi_judge_seats_reasoning_hang_on_exhaustion`.
**Method:** decomposed 3-probe battery (per the seat scar — terse bounded prompts beat a monolith), each `timeout 1800` background, default-refute. Probe prompts: `$CLAUDE_JOB_DIR/tmp/sho_probe{1,2,3}_*.txt`; raw verdicts: `sho_out{1,2,3}.txt`.

## The three probes

| Probe | Target invariant | Verdict | Outcome |
|---|---|---|---|
| 1 | fdio **write-path safety** (symlink/TOCTOU/FIFO/escape/fail-open) | **SAFE** | no exploit; 2 disclosed residuals below |
| 2 | **forgery closure** (Serialize-only authority + untrusted reader) | **SAFE** on authority; **1 real defect** | fix committed `9897609` |
| 3 | **correctness invariants** (R2-1 parity · NG-1 · two-lane · superset) | **HOLDS** (2 of 4 with honest scope-limits) | no code change; disclosures below |

## The one genuine defect — FIXED (`9897609`)

**reader::fold_lines i64 accumulator overflow (probe 2, point 3).** `report.total_orphans_closed += delta` accumulated
attacker-controllable `orphan_count` deltas (`series.jsonl` is untrusted/tamperable) with a raw `+=`. A log alternating
`usize::MAX, 0, usize::MAX, 0` yields two `+i64::MAX` closed-deltas under the byte cap → **panic under debug
overflow-checks (a DoS on this advisory reader)** or silent wrap on release. **Fix:** `saturating_add` (advisory
monotonic ceiling, capped at `i64::MAX`, never crashed). The *subtraction* at `reader.rs:299` was proven overflow-free
(both operands clamped to `[0, i64::MAX]`) and left unchanged — minimal surgical fix. Verbatim exploit vector pinned:
`fold_lines_saturates_a_tampered_orphan_count_overflow_never_panics` (64-bit-guarded — the clamp only engages, hence the
overflow only exists, where `usize::MAX > i64::MAX`). **Not an authority hole** — the reader never gates actuation and
never re-enters the audit graph; advisory-integrity + no-panic hardening.

## Disclosed residuals — no code change, recorded for honesty

1. **(probe 1, pt 13) same-FS hardlink of a victim regular file as the leaf** would pass the `fstat` regular-file check
   (a hardlink to a regular file *is* regular). **Out of the threat model:** ll-ultramap runs at the invoking user's UID
   (no setuid boundary), so the process can write nothing the user can't already write; and `protected_hardlinks=1` is
   the modern-Linux default. The `O_NOFOLLOW`+`fstat` funnel closes the symlink/FIFO/device/escape classes, which is its
   job. Noted, not fixed.
2. **(probe 1, pt 4) a partial/short write can tear a JSONL line** — log integrity, not resolve subversion; and the
   reader already counts+skips torn lines (`malformed_skipped`). Write-tear + read-skip close each other by design.
3. **(probe 3, C2) NG-1 scope-limit:** the wildcard-free `freshness_wire_tag` match forces a compile error on a 9th
   `Freshness` variant, but forces *handling*, not *correct* handling — a new arm could still deliberately map to a lying
   `"FreshAtHead"`. That is the careless/insider-dev threat, **out of NG-1's scope**: NG-1 + gate `assert_7` is the
   tripwire against the *specific* undifferentiated bare-`fresh` regression, not a proof of universally honest labeling.
4. **(probe 3, C3) two-lane survival is bounded, not permanent** — the dedicated `series.negspace.jsonl` lane *moves* the
   eviction boundary (negspace frames survive *general*-lane rotation via an independent budget), it does not abolish it;
   a negspace frame is still evicted once negspace volume exceeds that lane's own cap. This is the honest bounded-log
   semantic, already documented in `emit.rs`, and matches D1 (conservative default, Luke sets depth).
5. **(probe 3, C4) the frame is an enriched PROJECTION, not a literal edge-superset.** Grok over-refuted here: the edge
   set is *every edge with ≥1 present endpoint across ALL provenances* (`edges_incident_to` chains
   `edges_from+edges_to+attesting_edges`, no Exact-only filter — real inferred/census edges between two present anchors
   ARE projected). The **only** omission is both-endpoints-absent storage-tolerance edges, which reference AnchorIds
   present *nowhere* in the frame's anchor universe (they belong to neither the edge set nor negative-space) — correctly
   dropped to keep the frame internally consistent. Faithful to framework §7 ("superset of THE GRAPH" = the audit graph's
   observable content). Documented in-code ("at least one present endpoint").
6. **(probe 3, C1) `kill_test` characterization:** `kill_test` calls the library and *documents* CLI-serde parity; it does
   not itself execute a lib-vs-CLI byte-compare. Emit/resolve parity is proven in `emit.rs` unit tests + the CLI's
   separate `attempt_resolve_emit` after pure `resolve_symbol`. Described honestly (a prior draft over-claimed kill_test
   proves the byte-parity).
7. **(probe 3, C1) panic-in-`offer`:** `resolve_and_emit`'s `let _outcome` discards `offer`'s result but does not catch a
   *panic*. Audited: the emit write path is **panic-free by construction** (grep-confirmed zero raw
   unwrap/expect/panic/unchecked-arith in `emit.rs` non-test code; the `+= 1` sites are bounded monotonic counters). The
   crate's own `FileFrameSink` upholds the `FrameSink` never-panic contract; a hostile third-party sink is the caller's
   contract to keep. No `catch_unwind` added (would complicate the generic signature and subtly change fail-open).

## Gate at seal
`ll-ultramap --all-targets` (RUSTUP_TOOLCHAIN=stable, CARGO_TARGET_DIR=./target): check/clippy -D/pedantic/test/doc =
0/0/0/0/0 · kill_test 51/0 · doctests 13/0 · freeze COHERENT (no frozen surface touched). 12 unpushed on
`docs/habitat-graph-coverage-20260711` — **push = Luke @ 0.A door.**

## Status
**P1-B COMPLETE + SEALED.** Next: P1-C cache waves C0→C1→C2→C3 (all `buildable_now`, pure additive `cache/` module,
never edits resolve.rs/audit.rs/frozen oracles), each closed with the same rhythm (forge build → main-loop re-gate
`--all-targets` → freeze COHERENT → cross-family SHO → explicit-path commit). Then the P1-C seal SHO.
