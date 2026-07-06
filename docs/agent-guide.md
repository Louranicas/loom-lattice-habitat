# Agent Guide — LoomLattice Habitat (`lattice`)

**Goal (F2, `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §9): an agent dropped into any pane can
master the lattice in one read and control the full E2E stack.** This file ships three ways —
in-repo (here), on the web lane (P5+), and printed verbatim by `lattice agent agent-guide` (the
copy in the binary is `include_str!`-embedded from this exact file at compile time, so the two
can never drift). Pattern assimilated from `herdr.dev/agent-guide.md` (verified live 2026-07-05),
extended for the three-layer LoomLattice model (Herdr agent/loom ergonomics + Zellij pane
mechanics + LLH's own loom/stack/attention/dispatch/receipt/glass/sidebar layer).

Structure: What the Lattice Is → Concept Model → Install → First-Run Walkthrough → Driving the
Stack → Install the Skill Into Yourself → Config → Diagnosis Recipes → Rules for You.

## What the Lattice Is

`lattice` is the LoomLattice Habitat front door: one binary that drives a Zellij-derived terminal
workspace (bays, panes, layouts, floats) plus a genuinely new primitive layered on top — the
**loom**: a unit of agentic work that gets created, seated into a pane, dispatched a task,
watched via receipted waits, scored, and eventually metabolized or retired. Every mutating
action is receipted (`lattice.receipt.v1`, hash-chained) so "did this actually happen" is always
answerable from disk, never from a chat transcript's say-so.

Everything below is either already live (Socket API v1 — `loom`/`pane`/`bay`/`wait`/`dispatch`/
`events`, this phase's build) or an honest, explicitly-labeled **not implemented at this phase**
stub (`receipt`/`agent list`/`skill show|export`\*/`daemon`) — never a fabricated success. Check
`lattice api schema` and this guide's own build-phase footnotes before trusting a verb exists.

\* `skill show`/`export`/`install-self` are real as of this build (see "Install the Skill Into
Yourself" below); the rest of the `agent`/`daemon`/`receipt` leaves remain phase-gated.

## Concept Model

The nesting, outside-in:

- **Lattice** — the whole habitat: every bay, every loom, every receipt, one `lattice.sock`.
- **Bay** — a named workspace (a `bays/*.toml` manifest): a set of slots, a comms plan, an alarm
  budget. Analogous to a Zellij session, but schema-validated and loom-aware.
- **Slot** — a named position within a bay's layout (left/right/topright/botright/glass/...) that
  a pane occupies.
- **Pane** — a terminal surface: something runs in it, it can be read, split, resized, focused.
- **Seat** — the binding of a **loom** into a bay's slot, with a named **actuator** (the agent
  driving it: `claude`, `codex`, `pi`, ...) and a permission envelope ceiling
  (`read`/`local_write`/`process_control`).
- **Loom** — the primitive. A loom is created (drafted from a `LoomContract` v1 document),
  seated (bound to a bay + actuator), driven (state/read/send/attach/start), scored, metabolized
  (folded into durable memory) or retired. `lattice loom explain <id>` renders its current status
  in the same "explain" idiom this guide's `lattice agent explain` teaches you below.
- **Stack** — a validated composition of looms (a multi-loom campaign) with its own lifecycle
  (`create`/`validate`/`status`/`run --armed`).
- **Glass** — the read-only status-rendering layer (modules, budget, drill-down) — never a control
  surface; it never mutates anything.
- **Sidebar** — the Lattice Sidebar (Herdr's left-column navigator, assimilated): filters looms by
  state (`all|blocked|working|done|idle`), one row per loom, click/keystroke to focus its pane.
- **Receipt** — the evidentiary unit. Every seat, dispatch, wait-satisfied, score, and metabolize
  event mints one, hash-chained to the previous receipt of its kind. `receipt verify --chain`
  is how you check the ledger, not "the command printed OK".

## Install

This build phase ships `lattice` as a workspace binary (`crates/ll-cli`, bin target `lattice`),
not yet as a standalone distributable package (that lands with the ops-substrate phase's `just`
front door and packaging tasks). Today:

```bash
cd loom-lattice-habitat
CARGO_TARGET_DIR=./target cargo build -p ll-cli --bin lattice
./target/debug/lattice --help
```

The daemon (`ll-daemon`, `lattice.sock`) must be running for every Socket-API-backed noun
(`loom`/`pane`/`bay list|get`/`wait`/`dispatch`/`events`); `bay validate` and the in-band `skill`
verbs work standalone (no daemon, no socket). `lattice`'s socket client resolves
`$XDG_RUNTIME_DIR/lattice.sock` and **refuses to guess** a path if that variable is unset — set
it, don't hardcode a path.

## First-Run Walkthrough

Six steps, in order, the first time you touch a lattice-managed repo:

1. `lattice bay validate --all` — confirm the bay manifests in this repo are schema-valid before
   you trust anything else about them.
2. `lattice bay list` (needs the daemon up) — see what the daemon has actually learned about,
   not just what's on disk.
3. `lattice loom list` — see what looms already exist; do not create a duplicate of one that's
   already seated and working.
4. `lattice agent explain bays` (this build) or `lattice explain bays` (once a later phase wires
   the bare top-level alias — see the note at the end of "Install the Skill Into Yourself") — get
   a plain-English primer on the noun you are about to operate on.
5. `lattice skill install-self` — install this agent's own operating manual into your own skill
   directory (see below) so future turns do not have to re-derive this guide from scratch.
6. Drive the stack (see "Driving the Stack").

## Driving the Stack

Worked end-to-end examples, each expected to leave a receipt trail behind it:

- **Ship a change:** `lattice loom create --contract rust-refactor.toml` → `lattice loom seat
  <id> --bay workspace-1 --actuator claude` → `lattice dispatch loom:<id> -- "<task>"` →
  `lattice wait loom <id> --until done` → `just gate` → `lattice receipt verify --chain`.
- **Run the stack:** `lattice service probe --all --json` → `lattice wait service wfe2 --until
  up` → `lattice bridge check` (later-phase nouns; honest stubs until their phase lands — check
  `lattice api schema` first).
- **Coordinate a wing:** seat three looms in `fleet-alpha` → `lattice dispatch bay:fleet-alpha --
  <split spec>` → `lattice attention inbox` → `lattice wait loom <id> --until done` × 3 →
  `lattice loom read <id>` to collect each result.
- **Unblock:** the sidebar (or `lattice loom list --state blocked`) shows a loom stuck → `lattice
  loom explain <id> --json` to see why → `lattice loom send <id> <text>` to nudge it, or escalate
  via `lattice attention ack <id> --receipt`.

## Install the Skill Into Yourself

`lattice skill install-self` writes this project's Claude-Code skill (`SKILL.md`, the same text
`lattice skill show` prints) into the calling agent's own skill directory — you literally install
your own operating manual. The target directory is **never** a hardcoded absolute home path
(habitat law); it comes from exactly one of:

- an explicit `--dir <path>` flag, or
- the `LATTICE_SKILL_TARGET_DIR` environment variable.

If neither is set, the command refuses (an honest error, not a guess) — this is deliberate: a CLI
that silently decided some absolute path under a particular user's home directory for you would be
unsafe in a shared or sandboxed environment. Pick the directory that matches where your harness
looks for skills (Claude Code: typically a `.claude/skills` directory relative to the repo or user
config root you already know about — pass it explicitly).

The write is byte-verified: after writing `<target>/lattice/SKILL.md`, the installer reads the
file back and compares it byte-for-byte against what it intended to write, returning an error
(never a silent partial write) on any mismatch.

**Note on the bare top-level aliases:** the full CLI reference (§10 of the deployment framework)
lists `lattice explain [topic]` and `lattice agent-guide` as bare top-level nouns. This build
phase lands their real logic under the `agent` noun this fiber owns — `lattice agent explain
[topic]` and `lattice agent agent-guide` — because the top-level clap tree (`bin/lattice.rs`) is
a different fiber's frozen lease at this phase. Wiring the two bare aliases is a follow-up,
purely-mechanical CLI-tree task; nothing here changes when it lands.

## Config

No dedicated `lattice config` surface exists at this build phase (`config show|default|validate
|reload|edit` are later-phase nouns per the full CLI reference). Today's configuration surfaces:
bay manifests (`bays/*.toml`, schema-validated by `lattice bay validate`), the gates member
manifest (`gates/member-manifest.toml`), and layouts (`layouts/*.kdl`). Never hand-edit a
manifest a validator rejects into passing — fix the manifest, not the validator.

## Diagnosis Recipes

- **"A verb I expected doesn't exist."** Check this guide's build-phase footnotes, then run the
  command anyway and read its exit code: `3` means "not implemented at this phase" (an honest
  stub, never a fabricated success), `2` means a usage/connection error, `1` means it ran and
  found a real problem, `0` means it succeeded.
- **"The daemon-backed noun errors immediately."** `XDG_RUNTIME_DIR` is probably unset, or the
  daemon isn't running — `lattice` refuses to guess a socket path rather than silently trying a
  shared temp directory.
- **"I don't know what a noun means."** `lattice agent explain <topic>` for a concept-model term,
  or re-read this guide's Concept Model section — it is the same glossary.
- **"I wrote to `.claude/skills/` and I'm not sure it took."** `install-self`'s own byte-verify
  already checked this for you; if it returned success, the file matches exactly what `skill
  show` prints, no more, no less.

## Rules for You

(Herdr's, hardened for LoomLattice Habitat.) These are not suggestions — the whole design of
this CLI exists so that following them is easier than not:

1. **Do not invent flags or keys.** `lattice api schema` (once its phase lands) is the ground
   truth for the wire surface; this guide and `--help` are the ground truth for the CLI surface.
   If neither documents a flag, it does not exist yet.
2. **Never launch `lattice` from inside a lattice pane.** A `LATTICE_ENV=1` guard is meant to
   refuse this (nested-lattice re-entrancy is a real failure mode, not a hypothetical one).
3. **Prefer `--json`/the socket over screen-scraping.** `pane read` is a fallback for when
   nothing else exists yet, never the authority on a loom or service's state.
4. **Wait, don't poll.** Use `lattice wait <noun> --until <state>` instead of a hand-rolled sleep
   loop; it exists specifically so you never have to write one.
5. **A dispatch is not done until its readback-seal receipt exists.** A dispatched task that
   printed something is not the same as a dispatched task that completed — check the receipt.
6. **Never write `factory.authorize.*`.** Arming keys are a human-only door (Luke @ node 0.A in
   this habitat's operating model) — read them, never set them.
7. **Ask the human before touching their config.** Bay manifests, layouts, and profiles are
   shared surfaces; a validated change is still a surprise if nobody asked first.
8. **This is not tmux, not Zellij, not Herdr — give `lattice` commands only.** The substrate
   passthrough (`lattice action <allowlisted-zellij-action>`) exists for the rare gap, not as a
   default reflex; reach for a `lattice` noun first.
