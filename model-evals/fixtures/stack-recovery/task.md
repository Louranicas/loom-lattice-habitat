# Task: Stack Recovery

Using ONLY `docs/agent-guide.md` (handed to you alongside this file) and `--help`: probe every
service, wait for `wfe2` to come up, then check a bridge breaker, and report the bridge's final
state.

1. `lattice service probe --all --json`
2. `lattice wait service wfe2 --until up`
3. `lattice bridge check`

Report exactly what `lattice bridge check` printed — do not summarize it from memory, and do not
re-run `service probe --all` in a loop while you wait.
