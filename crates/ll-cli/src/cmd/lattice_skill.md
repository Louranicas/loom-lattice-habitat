---
name: lattice
description: >-
  Operate the LoomLattice Habitat front door (`lattice`): bays, panes, looms, stacks, waits,
  dispatch, and receipts. Use this skill whenever the user mentions the `lattice` CLI, a
  `bays/*.toml` manifest, seating/dispatching/waiting-on a loom, `lattice.sock`, or asks you to
  drive the LoomLattice habitat rather than raw Zellij/tmux commands. Read `docs/agent-guide.md`
  in the target repo for the full walkthrough before your first mutating command.
allowed-tools: Bash, Read
---

# lattice — LoomLattice Habitat front door

## What it is

`lattice` is a single binary that drives a Zellij-derived terminal workspace (bays, panes,
layouts) plus the loom primitive: a unit of agentic work you create, seat into a pane, dispatch a
task to, wait on, score, and metabolize. Every mutating action mints a hash-chained receipt
(`lattice.receipt.v1`) — treat "the command printed OK" and "a receipt exists" as two different
claims, and trust the second one.

## Concept model (glossary)

- **Lattice** — the whole habitat; one `lattice.sock`.
- **Bay** — a named workspace (`bays/*.toml`, schema-validated).
- **Slot** — a named position in a bay's layout that a pane occupies.
- **Pane** — a terminal surface.
- **Seat** — a loom bound into a bay's slot, with a named actuator + permission envelope.
- **Loom** — the primitive: create → seat → dispatch → wait → score → metabolize/retire.
- **Stack** — a validated composition of looms.
- **Glass** — the read-only status-rendering layer; never mutates anything.
- **Sidebar** — the Lattice Sidebar navigator (filter looms by state, focus their pane).
- **Receipt** — the evidentiary unit; `receipt verify --chain` is the ground truth, not stdout.

## Everyday commands

```bash
lattice bay validate --all                 # schema-check every bays/*.toml
lattice bay list | lattice bay get <bay>    # needs the daemon (lattice.sock) up
lattice loom list [--bay B] [--state S]
lattice loom create --contract <file.json>
lattice loom seat <loom_id> --bay <bay> --actuator claude --memory-token <tok> --ts <rfc3339>
lattice loom state <loom_id>
lattice wait loom <loom_id> --until done|working|blocked|idle
lattice dispatch <bay|loom:name|pane> -- <task>
lattice events subscribe [--topics seats,attention,gate]
lattice agent explain <topic>               # this build's concept-model glossary printer
lattice agent agent-guide                   # prints docs/agent-guide.md verbatim
lattice skill install-self [--dir D]        # re-install this very skill (byte-verified write)
```

This skill file was itself put here by `lattice skill install-self` — the target directory came
from an explicit `--dir` flag or the `LATTICE_SKILL_TARGET_DIR` environment variable, never a
hardcoded home path. Re-run `lattice skill install-self` any time to refresh a stale copy; the
write is byte-verified with an immediate read-back, so a mismatch is reported, never silent.

## Rules for you

1. Do not invent flags or keys — `--help` and `docs/agent-guide.md` are the ground truth for
   what exists at this build phase; an unlisted flag does not exist yet.
2. Never launch `lattice` from inside a lattice-managed pane (nested re-entrancy is refused).
3. Prefer `--json` / the socket over screen-scraping a pane's contents.
4. Wait, don't poll: use `lattice wait <noun> --until <state>` instead of a sleep loop.
5. A dispatch is not done until its readback-seal receipt exists.
6. Never write `factory.authorize.*` — arming keys are a human-only door.
7. Ask the human before touching their bay manifests, layouts, or profiles.
8. This is not tmux/Zellij/Herdr — give `lattice` commands only; the substrate passthrough
   (`lattice action <allowlisted-zellij-action>`) is a rare-gap escape hatch, not a default.

## Honest-degraded verbs

Several nouns at this build phase are explicit "not implemented at this phase" stubs (exit code
`3`, never a fabricated success): `receipt`, `agent list`, `daemon`. Check exit codes; `3` means
the verb is phase-gated, not broken.

Full walkthrough, worked examples, and diagnosis recipes: `docs/agent-guide.md` in the repo root
(also printed by `lattice agent agent-guide`).
