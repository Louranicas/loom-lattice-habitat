# GATE-LL-SPIKE receipts — STATUS: PENDING ATTENDED RUN

No valid capability receipts exist yet. The `superseded-20260706-empty-evidence/`
set was minted by the first `--live` run from readback silence (plugin never
instantiated in the never-attached background session) and is retained as
evidence of the harness defect, NOT as capability truth. The harness now fails
closed. Mint path: operator attaches (`zellij attach ll-burnin`), then the
conductor re-drives `scripts/spike-capabilities.sh --live`.
