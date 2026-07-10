# Task: Wing Coordination

Using ONLY `docs/agent-guide.md` and `--help`, coordinate a three-loom wing inside the
`fleet-alpha` bay:

1. Seat three looms into `fleet-alpha` (one `lattice loom seat <id> --bay fleet-alpha --actuator
   claude` per loom).
2. Dispatch a split spec across the whole bay: `lattice dispatch bay:fleet-alpha -- <split
   spec>`.
3. Drain the attention inbox: `lattice attention inbox`.
4. Wait for each of the three looms to finish: `lattice wait loom <id> --until done`, once per
   loom.
5. Collect every result: `lattice loom read <id>`, once per loom.

Do this for all three looms before reporting back.
