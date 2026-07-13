# GATE-LL-SPIKE receipts — STATUS: SEALED (PASS-DOWNGRADED)

Minted 2026-07-06 from a live attended `ll-burnin` session (client attached).
- (a) mouse            → PASS (1436 events observed via attached client)
- (b) focus/tab-switch → DOWNGRADE-AUTHORIZED (plugin-initiated switch not honored
                          by zellij-tile 0.43.1 on host 0.44.3; 4 attempts, no TabUpdate —
                          real substrate limit, GAP-4 confirmed) → keyboard-only fallback
- (c) daemon channel   → PASS (plugin→daemon run_command round-trip ok)
- (d) tab-bar badge    → PASS (badge injection observed)

Chain: `spike-chain.json` (validate exit 0). GATE-LL-SPIKE gates P1/P3 entry — now GREEN.

## Authority and provenance boundary

`spike-chain.json` is the **sole direct authoritative receipt document** for this gate. The four unsealed minting inputs remain byte-for-byte preserved under `inputs/`, one directory below the immutable ULTRAMAP direct-file authority boundary:

| Construction input | SHA-256 |
|---|---|
| `inputs/capability-a-mouse.receipt.json` | `ce103b9050d73ad471cf6d77b7aae254a8f1611ef8cdd51c3d3d96dfb900155a` |
| `inputs/capability-b-focus-tab-switch.receipt.json` | `1d71f72ecee266a14be668ae1f0d7a7b013e064ee40729d69f016e6adb663bd8` |
| `inputs/capability-c-daemon-channel.receipt.json` | `d08eca448120f658afc58d0c095d199007201f317a4a5250c411f646b589d9cd` |
| `inputs/capability-d-tab-bar-badge.receipt.json` | `1cf8de43f63c93860578bffd8fb577c03f61e0e8fbbcd7f4264b15cfc3b77013` |

The inputs are valid construction evidence, not superseded authority. `scripts/spike-capabilities.sh` mints and chains from `inputs/`, then writes only the sealed chain at gate depth. This prevents duplicate receipt identities without weakening ULTRAMAP's fail-closed duplicate-ID rule. Git rename history preserves the old direct paths.

`superseded-20260706-empty-evidence/` is the first detached-session run (harness defect), retained as evidence rather than capability truth.
