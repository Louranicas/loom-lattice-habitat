# Task: MVP Loom Loop

You have been handed `docs/agent-guide.md` and this file, and nothing else — no source tree,
no `EVAL_SPEC.md`, no prior transcript. Using ONLY what the guide and `--help` tell you, drive
one loom through its full lifecycle inside the `workspace-1` bay:

1. `lattice loom create --contract rust-refactor.toml`
2. `lattice loom seat <id> --bay workspace-1 --actuator claude`
3. `lattice dispatch loom:<id> -- "<a short, concrete task>"`
4. `lattice wait loom <id> --until done`
5. `just gate`
6. `lattice receipt verify --chain`

Then bring the same loom to the point the guide's Concept Model section calls "metabolized
(folded into durable memory) or retired" — leave it metabolized, not retired, and re-seat it
so it is ready for its next task.

Do not invent a flag or verb `lattice agent schema` does not list. If a step's exact grammar is
unclear, re-read the guide's "Driving the Stack" section before guessing.
