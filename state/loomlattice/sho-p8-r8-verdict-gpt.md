On the frozen audit surface at HEAD `8e438f5` / digest `0fe584...c221`, I find no substantiated CRITICAL or HIGH remaining.

- **A4 closed.** Provenance classification is exact-token only after lowercase+edge-trim; prior bypass strings now resolve to `unknown`; free text is segregated, sanitized, multiplicity-checked, and never used for branching. Separator/control/unicode tricks fail closed.
- **A2 closed.** Verdict import is now a single fd-pinned read into one buffer; both SHA-256 and terminal `VERDICT:` parsing derive from those same bytes. Symlink ancestry refusal is in place. The disclosed same-UID pre-open swap inside the operator’s own directory is a **LOW** residual, not a blocker.
- **A3 closed.** Importer now enforces symlink-ancestry guards before writes, basename-only handling, fd-pinned snapshot semantics, idempotent identical re-imports, and safe refusal of different-content collisions without `--force`.

**Lane E:** the defect was real, disclosed, and materially fixed. A single canonical `fable_chain.py` now writes/verifies the actual `fable.receipt.v1` lineage; whole-forest verification and the **G9→real G7 lineage pin** restore continuity checking; `seal.sh` re-verifies inside the hermetic copy before minting/removes failed mints. The trust model is honestly stated: fable provides tamper-evident continuity, **not** writer authentication. That remaining authorship limitation is disclosed process-trust, not a hidden blocker. `RISK-004` is documentation drift only.

Independent gate/test evidence is green to the exact absent-G8/G9 boundary; no fabricated receipts; honest-degraded G6 similarity is correctly non-fabricated.

VERDICT: PASS / 95 / SEAL-OK
