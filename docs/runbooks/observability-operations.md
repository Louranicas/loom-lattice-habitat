# Runbook — Observability Operations (OBS Wave 7, SPEC §20)

> Operating procedures for the LoomLattice observability plane: the
> `ll-observe` substrate, the JSONL sink, and the read-only observer socket.
> Everything here is READ-ONLY against the daemon; no procedure in this
> runbook mutates domain state. Current posture: **default-off** — nothing
> constructs a sink or binds the observer socket until enablement is
> reviewed (rollout §18 row 7) and switched on deliberately.

## 1. Discover the socket paths (never hardcode a UID)

Both sockets live under the session's real runtime directory:

```bash
RUNTIME="${XDG_RUNTIME_DIR:?refusing to guess a runtime dir}"   # fail-closed, no /tmp fallback (OBS-UDS-001)
CONTROL="$RUNTIME/lattice.sock"
OBSERVE="$RUNTIME/lattice-observe.sock"
```

An unset/empty `XDG_RUNTIME_DIR` is an error to surface, not to paper over —
the daemon itself refuses the same way (`socket.rs`
`resolve_runtime_dir_strict`).

## 2. Confirm type and permissions before connecting

```bash
stat --format '%F %a %U' "$OBSERVE"
# expect: "socket 600 <you>"; parent dir: drwx------ (0700)
stat --format '%F %a' "$(dirname "$OBSERVE")"
```

- **Not a socket** → do NOT delete it; something else owns the path. The
  daemon refuses to bind over a non-socket occupant (`OBS-CTL-007`) — so
  should you.
- **Socket exists but connect refuses** → stale socket from a crashed
  daemon. Safe to leave; the next bind clears a genuine stale SOCKET
  itself.
- **Mode wider than 0600** → treat as an incident; the bind door tightens
  to 0600 (`OBS-UDS-002`) so a wider mode means the file is not ours.

## 3. Read schema, capabilities, and self-health

The observer protocol is newline-delimited JSON; every response carries
`"schema":"lattice.observe.v1"` (`OBS-UDS-007`). With only a shell:

```bash
printf '{"method":"observe.schema"}\n'      | timeout 3 nc -U "$OBSERVE"
printf '{"method":"observe.health"}\n'      | timeout 3 nc -U "$OBSERVE"
printf '{"method":"observe.metrics"}\n'     | timeout 3 nc -U "$OBSERVE"
printf '{"method":"observe.components"}\n'  | timeout 3 nc -U "$OBSERVE"
```

- The method set is a CLOSED read-only allowlist; anything else returns
  `unknown_or_mutating_method` (`OBS-UDS-008`). `observe.logs.tail` and
  `observe.subscribe` return `deferred_unavailable` — that is honest
  deferral, not breakage.
- Request lines are bounded at 4096 bytes (`OBS-UDS-004`); at most 4
  concurrent clients (`OBS-UDS-005`); 2-second read/write deadlines
  (`OBS-UDS-006`). An `over_capacity` refusal means back off, not retry-storm.

## 4. Distinguish the three "something is wrong" states

These are DIFFERENT conditions — never collapse them (`OBS-MET-008`):

| Signal | Meaning | Where you see it |
|---|---|---|
| **Domain unhealthy** | The daemon/service itself is failing | control socket probes, receipts, `cc-health` — NOT this plane |
| **Observation degraded** | The plane is losing its own data; domain unaffected by design | `observe.metrics` → `dropped_total`/`rejected_total` rising; `observe.health` → `sink_health: "degraded"` |
| **Unknown** | Absence of signal — never reported as healthy | `observe.components` → freshness `unknown`; coverage `declared_unwired` |

Rules of thumb:
- `dropped_total` rising ⇒ the bounded bus is saturating; the DOMAIN is
  fine (containment is proven by `OVERHEAD-MODE5` in the Wave-6 baseline).
- `sink_health: "degraded"` ⇒ disk/log trouble; counters say how many
  records were lost; control was never blocked (`OBS-ARCH-001`).
- A component missing from `freshness` ⇒ nothing has emitted yet — that is
  `unknown`, not green. Coverage families listed `declared_unwired` are
  honest not-yet-wired declarations (`SPEC §9.2`), not failures.

## 5. Read the JSONL sink (when enabled)

One complete JSON object per line (`OBS-LOG-001`); rotation shifts
`observe.jsonl → observe.1.jsonl → …` with bounded retention
(`OBS-LOG-007`). Files are 0600 in a 0700 directory (`OBS-LOG-008`).

```bash
tail -5 <log-dir>/observe.jsonl | python3 -m json.tool --json-lines
```

Records contain schema, wall + monotonic time, level, phase, component,
operation, outcome — never pane content, prompts, or entity IDs
(`OBS-DATA-*`; enforced by type in `ll-observe::privacy`).

## 6. Benchmark / overhead check

```bash
cargo build --release -p ll-daemon --bin ll-observe-bench
LL_BENCH_COMMIT=$(git rev-parse --short HEAD) \
  ./target/release/ll-observe-bench --out bench-results/run-$(date +%Y%m%d).tsv
```

All verdicts are `informational` until the baseline review promotes the
§16.6 objectives to gates. Compare against
`docs/design/OBSERVABILITY_WAVE6_BASELINE.md`; a row marked
`invalid_oracle_failed` means the CORRECTNESS oracle broke — investigate
that before reading any timing number (`OBS-BENCH-005`).

## 7. Enablement and rollback (staged, deliberate)

Current default: **no-op**. Production behavior is byte-identical with the
plane compiled in but unconstructed — the Waves 2–4 equivalence suites pin
this, and `observe_default_off_binds_no_observer_socket` pins that no
observer socket appears without opt-in.

- **Enable** (post-review; the Wave-7 review PASSED): start the daemon
  with `LATTICE_OBSERVE=1` — exactly `"1"`, no fuzzy parsing. That single
  knob brings up the whole plane: taps into the hub/API/ledgers, the
  single-owner aggregator thread, the JSONL sink at
  `${LATTICE_OBSERVE_LOG_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/loom-lattice/logs}`,
  and `lattice-observe.sock`. Enablement is **fail-closed**: if the sink
  directory or observer socket refuses, the daemon does NOT start — it
  never silently runs without the observation you asked for.
- **Rollback** (`SPEC §18`): restart without `LATTICE_OBSERVE=1` — the
  default IS the rollback posture. Shutdown honors `OBS-LIFE-003`: stop
  accepting, unlink the observer socket, one final bounded drain +
  snapshot (loss beyond the bound stays visible in the counters); sink
  lines were already flushed per-append and the log files are retained.
  Rollback must NEVER delete or rewrite receipt evidence — receipts are
  not on this plane (`OBS-ARCH-004`) so no observability rollback can
  touch them.

## 8. Escalation

- Socket path occupied by a non-socket → find the squatter (`lsof`,
  `fuser`), never unlink blind.
- Persistent `deferred_unavailable` on documented methods after an
  enablement that claimed to include them → the claim is wrong; check
  `observe.schema`'s `methods` list, which is the wire truth.
- Any observation of pane content/secrets in a record or log line →
  treat as CRITICAL, stop the sink, capture the file, report. The type
  system is supposed to make this impossible; a sighting means a boundary
  was bypassed.
