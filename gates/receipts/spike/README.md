# GATE-LL-SPIKE receipts — STATUS: SEALED (PASS-DOWNGRADED)

Minted 2026-07-06 from a live attended `ll-burnin` session (client attached).
- (a) mouse            → PASS (1436 events observed via attached client)
- (b) focus/tab-switch → DOWNGRADE-AUTHORIZED (plugin-initiated switch not honored
                          by zellij-tile 0.43.1 on host 0.44.3; 4 attempts, no TabUpdate —
                          real substrate limit, GAP-4 confirmed) → keyboard-only fallback
- (c) daemon channel   → PASS (plugin→daemon run_command round-trip ok)
- (d) tab-bar badge    → PASS (badge injection observed)

Chain: spike-chain.json (validate exit 0). GATE-LL-SPIKE gates P1/P3 entry — now GREEN.
superseded-20260706-empty-evidence/ = first detached-session run (harness defect,
retained as evidence, not capability truth).
