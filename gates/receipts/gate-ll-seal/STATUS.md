# GATE-LL-SEAL — STATUS (P8 final seal, 2026-07-10 · S1009370)

**MINTED.** `GATE-LL-SEAL-0001-pass.json` (hash_self `98a5d897…`, chained off GATE-LL-8) —
the campaign's final hermetic seal. Minted by `scripts/seal.sh` after: working-tree copy →
whole-copy symlink scan (0) → provenance (base_head `8e438f5`, tree_digest `50d67543…`) →
all 14 `[mvp].hermetic_gates` re-proved in the copy (incl. full `just gate-stack`) →
whole-forest fable verify → the copy's own security-gate PASS → `at_seal_test_count=6975`
(this run's own `cargo test --workspace --lib`; deliberately narrower than the 4-stage gate's
7732 `--workspace`, not to be reconciled). Honesty: `fresh_clone=false` (HEAD-pinned dirty
tree, Luke's push door; re-cut as true clone post-push). Chain: genesis→G2→G3→G4→OPS→NAV→G6→
G7(c42a598b)→G9(7eb0ba28)→G8(3db01031)→SEAL(98a5d897); forest 44 receipts verifies clean
(`python3 scripts/fable_chain.py verify gates/receipts`).
**Live lane OPEN (Luke-attended):** 30-min soak + burn-in (`zellij --session ll-burnin
--new-session-with-layout layouts/gold-11.kdl`), WFE/LCM/nm-converge live rows, four-surface
seal persistence beyond the repo. MVP hermetic claim per gate-map `[mvp]` = satisfied.

## HL-R5 re-cut (2026-07-13 · S1009376 · Luke @ 0.A sign-off)

`GATE-LL-SEAL-0002-pass.json` (the promised post-push true-clone re-cut, `fresh_clone:
true-equivalent`) was RE-MINTED from forked sibling (hash_prev `3db01031` = G8, same as 0001)
to **successor of 0001**: hash_prev `98a5d897…`, new hash_self
`506c42186fb334cf4ad1a6b03076f1e76725cee3c769069841149e5cb2d99db8`. Supersession is chain DATA
(`links: supersedes`, provenance-class axis only); `98a5d897` (0001) remains the valid spine
member and the receipt every existing MVP-seal citation names. Spine now runs …G8→SEAL-0001→
SEAL-0002′(506c4218)→G9-0002′(8ede88f5 = resolved head). Forked original preserved at
`superseded/GATE-LL-SEAL-0002-pass.forked-original.json`. Adjudication:
`state/ultramap/ADJUDICATION-receipt-chain-fork-PROPOSAL.md` (workspace).
