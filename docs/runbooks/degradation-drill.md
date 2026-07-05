# Runbook: Degradation Drill — GATE-LL-1 Live Criterion 6

> Owner: T1.5 fiber. Authorities: `DESIGN_P1.md` §5 item 6 ("kill `lattice-daemon` ... all glass
> values grey + `⟨stale Ns⟩`, Spine line 4 `DAEMON DOWN` red, modules keep last frame; restart
> daemon → recovery; stale NEVER rendered green at any point"), `specs/TAB_TOPOLOGY_AND_GLASS.md` §7
> ("Degradation modes"), `gates/gate-map.toml` `GATE-LL-1` live criteria.
>
> **Never kill a habitat service.** This drill kills only the `lattice-daemon` process (once it
> exists — see Mode NOW below) inside the `ll-burnin` session this repo's own tooling created. It
> never touches ME/ORAC/PV2/SYNTHEX/etc., and it never touches the `stellar-bee` session.

---

## Honest framing: two modes

`docs/runbooks/burn-in-bring-up.md` §0 records that **no `lattice-daemon` process binary exists yet**
at this fiber's commit (`ll-daemon` is a library-only crate at P1; `ll-cli`'s `lattice` binary only
wires `bay validate`). That fact changes what "kill the daemon" can mean today:

### Mode NOW (no daemon process exists — the permanent-degraded proof)

There is nothing to kill, because nothing is running. **This is not a gap in this drill — it is the
honest starting condition**, and it still lets us prove the one invariant that matters most
(`TAB_TOPOLOGY_AND_GLASS.md` §3: "stale never renders green"):

```bash
# from docs/runbooks/burn-in-bring-up.md §1-2 (bring-up already done, ll-burnin session live)
zellij --session ll-burnin action go-to-tab 1
# locate the glass pane id via list-panes --json --tab, then repeat this 3x, a few seconds apart:
zellij --session ll-burnin action dump-screen --pane-id <GLASS_PANE_ID> --path /tmp/ll-burnin-drill-1.txt
sleep 5
zellij --session ll-burnin action dump-screen --pane-id <GLASS_PANE_ID> --path /tmp/ll-burnin-drill-2.txt
sleep 5
zellij --session ll-burnin action dump-screen --pane-id <GLASS_PANE_ID> --path /tmp/ll-burnin-drill-3.txt

# assert: DAEMON DOWN present in all three, and never any green-rendering marker
for f in /tmp/ll-burnin-drill-1.txt /tmp/ll-burnin-drill-2.txt /tmp/ll-burnin-drill-3.txt; do
  grep -q "DAEMON DOWN" "$f" || echo "UNEXPECTED: $f missing DAEMON DOWN"
done
```

Do the same for the `side` Sidebar pane, asserting `⟨stale` is present in all three dumps. **Record
this drill's verdict as `HONEST-DEGRADED (no daemon process exists yet) — the stale/down invariant
holds trivially and continuously; a real kill/restart recovery cycle cannot be exercised until a
`lattice-daemon` process + CLI start subcommand lands.`** This is a legitimate, mechanically checked
PASS of the *rendering-law* half of the invariant, honestly scoped short of the *lifecycle* half.

### Mode FUTURE (once a `lattice-daemon` process + CLI wiring exists)

Once `crates/ll-daemon` gains a `[[bin]]` target (a `lattice-daemon` binary that binds
`lattice.sock`, runs `probes.rs`'s health polling, and pushes `lattice://*` frames via
`publisher.rs`'s `TerminalSubstrate`) and `ll-cli` gains a way to start it (`lattice daemon start` or
equivalent, per `DESIGN_P0.md` §2's own note that this is "bin TARGETS of `ll-daemon`/`ll-cli`
respectively"), this drill becomes the full lifecycle proof:

```bash
# 1. Confirm LIVE state first (not the point of this drill, but the precondition for it to mean
#    anything): dump-screen the same panes and confirm real (non-"DAEMON DOWN") content, e.g. a
#    receipt-chain head and a real session label on the Spine, and a populated BAYS/LOOMS list on
#    the Sidebar (no "⟨stale" line).

# 2. Identify and kill ONLY the lattice-daemon process (never a habitat service):
pgrep -af 'lattice-daemon' | grep -v grep
# find the PID that matches, then:
kill <LATTICE_DAEMON_PID>
# NEVER: pkill -f lattice   (too broad — could match the `lattice` CLI/other tooling; always target
# the exact resolved PID, matching this repo's own preserve-list discipline)

# 3. Re-dump the same panes ~5-10s later (past the topic staleness threshold: 3 * cadence_ms, e.g.
#    6000ms for lattice://spine per its 2000ms cadence, `crates/ll-daemon/src/topics.rs`):
#    expect: glass rail shows grey values + `⟨stale Ns⟩`; Spine line 4 flips to `DAEMON DOWN` red;
#    every OTHER module keeps its last-known frame values (not blanked, not reset) — per
#    TAB_TOPOLOGY_AND_GLASS.md §7's "Daemon down" row. At NO point during this transition should any
#    value render green — grep the dump for the render kit's green color-grammar marker (once one is
#    committed to text output; today's plain-text `dump-screen` capture has no ANSI color unless
#    `--ansi` is passed, so use `--ansi` here specifically and grep for the render kit's own SGR
#    green sequence, or rely on the daemon-state text banner as the primary honest signal).

# 4. Restart the daemon (whatever its real start command turns out to be), then re-dump the panes
#    ~1-2 cadence cycles later: expect recovery — DAEMON DOWN clears, real content returns, and the
#    `dropped_frames` counter (if any frames were coalesced during the outage per the hub's
#    latest-wins law) is visible in the relevant module footer, never silently discarded.
```

---

## Mechanization

`scripts/burnin-drill.sh --selftest` mechanizes everything that does **not** require a live zellij
session (KDL structural validation via `scripts/kdl-validate`, wasm artifact presence, the
session-name guard logic, receipt-JSON shape assertions — ≥20 independent checks). `scripts/
burnin-drill.sh --live` mechanizes Mode NOW above end-to-end (dump-screen 3x, assert `DAEMON DOWN`/
`⟨stale` present in every dump, write the drill receipt) and is conductor/attended-only — it refuses
to run unless invoked by a human who has already completed `docs/runbooks/burn-in-bring-up.md` §1-2.
No fiber (including the one that authored this file) has executed `--live` against a real session;
per the same honesty discipline `scripts/spike-capabilities.sh` already established in this repo,
that is explicitly the conductor's/attended-operator's step, not the build fiber's.

## Drill receipt shape

`scripts/burnin-drill.sh --live` writes `gates/receipts/gate-ll-1/degradation-drill.<UTC-TIMESTAMP>.json`:

```json
{
  "drill": "degradation-drill",
  "mode": "now-permanent-degraded",
  "session": "ll-burnin",
  "timestamp_utc": "2026-...Z",
  "checks": [
    {"name": "spine tab1 dump 1 contains DAEMON DOWN", "pass": true},
    {"name": "spine tab1 dump 2 contains DAEMON DOWN", "pass": true},
    {"name": "spine tab1 dump 3 contains DAEMON DOWN", "pass": true},
    {"name": "side tab1 dump 1 contains stale glyph", "pass": true}
  ],
  "stale_never_rendered_green": true,
  "honest_note": "no lattice-daemon process exists yet; this drill proves the rendering-law half of the invariant only, not a kill/restart lifecycle — see docs/runbooks/degradation-drill.md Mode FUTURE"
}
```

This JSON is evidence for the conductor's GATE-LL-1 gate receipt (framework §11.2 step 5); it is not
itself a `lattice.receipt.v1` chain entry (that minting is `ll-core`'s concern, outside this fiber's
lease).
