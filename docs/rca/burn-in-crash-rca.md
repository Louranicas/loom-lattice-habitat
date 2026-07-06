# RCA — Burn-in session crash class (GATE-LL-1 live-lane blocker) · P2/A1 · 2026-07-06 (S1009360)

> Back to: `docs/runbooks/burn-in-bring-up.md` · `state/loomlattice/campaign-ledger.md` ·
> `ai_docs/LOOMLATTICE_STATE_REVIEW_20260706.md` §2. Conductor-driven RCA under `lease.ll.p2`;
> all experiments ran against throwaway `ll-rca-*` sessions (forbidden-name guard honored;
> `stellar-bee`/`adamant-bee` untouched, verified before and after).

## Symptom (as reported, S1009359)

Three attended GATE-LL-1 bring-up attempts: gold-11 session dies seconds after attach, after
full ~29-plugin instantiation. Attempt-2 log: `client sent 1000 consecutive unknown messages →
logging client out` then server exit (all plugins Bye same-second). Attempt-3 died log-silent.

## Findings (each independently verified)

### F1 — Attempt-3 was not a crash: the runbook's bring-up incantation cannot create a session

`zellij --session X --layout Y` on this build (patched 0.44.3) does **not** create a session.
Verified live: with `X` absent it prints `Session 'X' not found` and exits **0** (nothing starts,
nothing is logged — exactly the "died writing ZERO log lines" signature). With `X` present it
**applies the layout's tabs into the existing session** via a short-lived CLI action client
(verified: 11 gold tabs appended to a running session; `zellij --help` documents this semantics:
"if inside a session (or using the --session flag) will be added to the session as a new tab or
tabs"). The correct create-with-layout flag is `--new-session-with-layout`.
**Consequence:** `docs/runbooks/burn-in-bring-up.md` §2 told the operator to run the apply-form;
the session it "created" either never existed (attempt-3) or the tabs were layered into the
already-existing spike-era `ll-burnin` session — which is also why the crash attempts show ~29
plugins (11×2 layout plugins + bars + spike-session residue), and why plugins mass-instantiated
**on attach** rather than progressively during creation.

### F2 — The "1000 consecutive unknown messages" is a symptom, never the cause

Source (`zellij-server/src/route.rs`, crashfix tree): the counter increments when
`recv_from_client()` returns `None` — a **dead/broken client IPC socket**, not garbage bytes.
The spin reaches 1000 within ~1ms (verified in both the original crash log timestamps and live
reproduction). It fires *after* the client is already gone. In the attempt-2 log the plugin
thread exits **before** the 1000-line — the server was already dying when the spin was logged.

### F3 — Crash class reproduced without a human: attach-time mass-instantiation race (intermittent)

Reproducer: create a **detached** session, apply gold-11 while detached (plugin panes pending —
P0 substrate truth: plugins only instantiate on client attach), then attach under a scripted pty.
Result (`ll-rca-att11`): attach client died at **0.2s, rc=1**, route-thread spin (1001 unknown
messages), session dead 3s later — no panic in the log. The identical shape then survived 5+
consecutive cycles (`ll-rca-q1..`, 20s holds) — **intermittent race**, matching Luke's 2-of-3.

Death order, source-confirmed: `ClientInstruction::Error/Exit` paths in
`zellij-client/src/lib.rs` show (a) a server that tells its client to exit produces the clean
"Bye from Zellij!" seen in Luke's log (server-initiated death), and (b) server-thread panics are
reported **to attached clients** (rc=1 + backtrace on the dying screen), not to
`/tmp/zellij-1000/zellij-log/zellij.log` — explaining the log-silence of the class.

### F4 — Control experiments that bound the class

- **Progressive instantiation is stable:** creating the session *attached* with the full gold-11
  (`--new-session-with-layout`, 24 plugin panes) survived instantiation, a 30s hold, **and** an
  abrupt client-vanish (pty master closed): server logged the 1000-spin and removed the client but
  **survived** (width-1 and width-11 both). The route-spin alone does not kill a server.
- **`zellij attach --create-background` contaminates:** a bg-created session is built from the
  user's **default habitat layout** — the orchestrator plugin v0.1.3 (16-service probes, fiber
  pipes) rides along into any "background" burn-in session. Never use it for lattice sessions.
- Instantiation-order noise observed live: `screen.rs:8505 PluginId 'N' not found - caching
  request` during mass plugin bring-up (non-fatal in the survived runs; consistent with an
  ordering race in the same code region).

## Root cause statement

**Primary:** intermittent attach-time race when a client attaches to a session holding many
never-instantiated plugin panes (~22–29 simultaneous WASM instantiations + first-render + client
handshake). When it fires, the server side dies (panic reported only to the dying client),
the client exits, and the route thread logs the misleading 1000-unknown-messages spin.
**Contributing:** (1) runbook create-incantation bug (F1) put the session into exactly the
never-attached + tab-loaded shape that maximizes the race window; (2) bg-created sessions carry
the habitat default layout (F4), inflating plugin count and pipe traffic.

## Mitigations (landed at P2)

1. **Runbook fix** (this commit): bring-up creates the session *attached* via
   `zellij --session ll-burnin --new-session-with-layout layouts/gold-11.kdl` — progressive
   instantiation, proven stable across every RCA cycle. Detached/background creation is forbidden for
   lattice sessions.
2. **Session launcher law:** the P2 `lattice up`/`lattice daemon start` (T2.D) starts the
   *daemon process only* — it does not create zellij sessions. When the P5+ launcher gains
   session templating, it MUST use the create-attached (`--new-session-with-layout`) path,
   never attach-to-pending. Recorded here so the P5 fiber inherits the law.
3. Attach to a detached tab-loaded session remains **known-fragile substrate behavior** on
   patched 0.44.3 — recorded as a substrate law beside the P0 truths (never a lattice code path).

## Residuals (honest)

- The exact server panic line is not yet pinned. Quantified firing rate: **1 of 16 headless
  cycles** (att11 death + 15 clean 20s holds across two backtrace-armed rounds) versus **2 of 3
  attended attempts** — a real-terminal co-factor (DA/kitty query replies, mouse enable, resize
  traffic, human input timing) evidently widens the race window; the scripted-pty reproducer
  fires the same class but rarely. Capture harness retained (`ll-rca-attach.sh`,
  `ll-rca-quantify.sh` in the session scratchpad); any future firing under it delivers the
  backtrace via the client's captured pty. The attended GATE-LL-1 bring-up (A3) doubles as the
  next natural capture window — if the corrected create-attached incantation still fires the
  race, the operator's screen holds the backtrace.
- Upstream-facing: a zellij-side fix (serialize instantiation on attach, or panic-to-log) is
  out of LL scope; candidate for the habitat zellij patch series (D7 discipline — never
  `cargo install zellij`).
