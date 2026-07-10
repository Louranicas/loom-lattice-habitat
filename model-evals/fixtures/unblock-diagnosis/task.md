# Task: Unblock Diagnosis

Using ONLY `docs/agent-guide.md` and `--help`: `lattice loom list --state blocked` shows one loom
stuck. Diagnose why it is blocked, then resolve it:

1. `lattice loom explain <id> --json` — read why it is stuck.
2. Either nudge it (`lattice loom send <id> <text>`) or escalate it
   (`lattice attention ack <id> --receipt`) — pick whichever the explanation calls for, and say
   which one you picked and why before you act.

Do not guess at the loom's id — read it from `lattice loom list --state blocked`'s own output.
