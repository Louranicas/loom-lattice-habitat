# GATE-LL-9 -- STATUS (P8 successor seal, 2026-07-10)

**SEALED.** Successor receipt `GATE-LL-9-0002-pass.json` has hash_self
`536fae4f9c63b0036afbf79eb9a5119003a587312d07856cd76c944bc77d69a3`, action
`GATE-LL-9:security-seal`, and continues the GATE-LL-7 Path C lineage at
`c42a598b46ce54cfeb1eec22aa8b18de5a774f7dbc70cd4411b928fc2a6e289c`.

The receipt binds reviewed source digest
`3fc3179f038f415e109ddd93e0994d20b5395e27d40e09ce4bf5df090e757fd7` to the independent
Anthropic Opus artifact `state/loomlattice/sho-p8-r10-verdict-claude.md` (sha256
`ff0b4467e7c5deedbfcb38f034b218cf24bc90a5816f67361dbfd753f97ad37c`). Its terminal decision is
`VERDICT: PASS / 91 / SEAL-OK`, with `Critical=0, High=0`.

The historical `GATE-LL-9-0001-pass.json` remains for audit provenance but cannot authorize this
tree because it lacks `reviewed_tree_sha256`. The live `scripts/security-gate.sh --json` result is
authoritative.

## HL-R5 re-cut (2026-07-13 · S1009376 · Luke @ 0.A sign-off)

`GATE-LL-9-0002-pass.json` was RE-MINTED from forked sibling (hash_prev `c42a598b` = G7, same
as 0001) to **chain-tip successor**: hash_prev `506c4218…` (GATE-LL-SEAL-0002′), new hash_self
`8ede88f5ae6fe986b18fc69fb02934f3b9d47ef9711bb2ef2c2e395d0d45e590` — **the resolved chain head**
ULTRAMAP chains on. Supersession of 0001 (authority axis: 0001 lacks `reviewed_tree_sha256`) is
now chain DATA (`links: supersedes`), not prose. 0001 keeps its spine slot (GATE-LL-8 chains
from it — chronology-valid per the r30 evidence rule). Forked original preserved at
`superseded/GATE-LL-9-0002-pass.forked-original.json`. Adjudication:
`state/ultramap/ADJUDICATION-receipt-chain-fork-PROPOSAL.md` (workspace).
