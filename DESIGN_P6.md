# DESIGN_P6 — P6 Navigation & Profiles · LL-GENESIS-20260705

> P6 phase contract + as-built record (conductor-authored at seal). Authorities: kickoff
> `../loom-lattice/P6_KICKOFF_BRIEF_LL20260708.md` (the single P6 entry point), spec
> `../loom-lattice/SPEC_p6-nav-and-profiles_LL20260708.md` (§1–§5 + A1–A8), schematics
> `../loom-lattice/P6_NAV_PROFILES_SCHEMATICS_LL20260708.md`, gates SSOT
> `../loom-lattice/gates/gate-map.toml` (GATE-LL-NAV), `DESIGN_P5.md` (as-built P5 this builds on).
> Phase gate: **GATE-LL-NAV** (hermetic). Entry pre-condition: GATE-LL-OPS hermetic GREEN ✓ (`748d6956`).

---

## 0 · Laws bound at P6 (additions to the P0–P5 sealed truths)

| Law | Source | Consequence |
|---|---|---|
| **Nav actuation routes through the daemon `SendPermit`, never `ll-just`** | P6-N1 / DECISION 1; ruling-3036 | `ll-just` correctly keeps `zellij action` = MUTATING for *recipes* (P5-sealed, untouched); nav is a *separate* actuation path gated by the daemon's SendPermit sole gate. The two gates never merge. |
| **Nav actuation is a CLOSED typed allowlist — no free-form string** | P6-N2 / SPEC §1.2; acceptance A2 | `NavAction{GoToTab(BayPosition)\|MoveFocus(Direction)\|FocusSlotChord(Slot)}`; NO `Passthrough(String)`, no `From<String>`/`FromStr` minting actions from text (compile_fail-pinned). Injection is impossible by construction — there is no string to sanitize. |
| **`focus-next-pane` is never emitted, any spelling** | P0 zellij law; acceptance A1 | the `ll-gate` `PatternId::FocusNextPane` scanner coverage is extended to the new daemon nav module; only directional `MoveFocus` + validated `GoToTab` are emitted. |
| **Keymap SSOT lives in `ll-cli`; `ll-navigator` stays B3-frozen** | P6-N4 / DECISION 2 | the authoritative `ResolvedKeymap` model is `ll-cli`'s; `ll-navigator` is consumed as a frozen render-model reference, never mutated. |
| **Autolock fails CLOSED on probe error** | SHO Lane 4; acceptance A5 | a probe that cannot read the foreground command (`ProbeReading::Unavailable`) HOLDS the current lock; only a positive `Empty` reading releases. "probe failed" and "no app" are type-distinct, never conflated. |
| **Discoverability validation is non-bypassable by TYPE** | SHO Lane 5 | render functions require `&ValidatedKeymapView` (a private-field newtype constructible only through validation); an unvalidated `KeymapView` cannot reach a render path — enforced by the compiler, not convention. |
| **Local file I/O is inode-pinned, never path-re-resolved** | SHO Lane 3 (repo-write→arbitrary-write TOCTOU) | keymap apply/revert opens ONE `keymap` dirfd via `openat(O_DIRECTORY\|O_NOFOLLOW)` and does every read/write/rename/unlink `*at`-relative to it; no path is re-resolved after the fd is pinned, closing the check-then-use race by construction. |

## 1 · As-built map (T6.1–T6.4)

| Item | Crate(s) · files | Seal highlights |
|---|---|---|
| T6.1 keymap SSOT | `ll-cli/src/profiles/{mod,action,chord,editor,error,pack,conflict,resolve,store}.rs` + `cmd/{profile,keymap}.rs` | 5 embedded-as-data packs (lattice-gold/zellij-native/tmux-compat/vim-first/mouse-first), distinct-chord-checked; `Action` 25-variant closed vocab × `Chord` packed-`Modifiers` bitset; `profile detect` env>config>default behind injected `EnvReader`; `keymap conflicts --editor <nvim\|lazygit\|tmux>` names EXACT colliding chords (hand-derived ground-truth asserted); apply/revert single-level-undo, receipts via existing `ll_core::ReceiptChain`; **fd-relative inode-pinned I/O** (see §2). 174 + 5(r3) tests. |
| T6.2 nav action grammar | `ll-daemon/src/nav.rs` + `ll-cli/src/cmd/nav.rs` + `ll-gate/fixtures/violations/focus_next_pane/` | `ZellijActionSubstrate<R: CommandRunner>` sibling of the pipe substrate; closed `NavAction` (no `Passthrough`); `SendPermit` sole gate; `session_guard` re-checked every emit + stellar-bee refusal; `action_then_return`; breadcrumb receipt via one writer, dry-run receiptless; scanner extended (live scan of shipped `nav.rs`); nav CLI **preview-only**; `acquire_send_permit_from_authority()` paved-road resolves the Decision from a snapshot (never caller-supplied). 112 tests. |
| T6.3 autolock | `ll-agent/src/autolock/{engine,manifest,probe,nesting,mod}.rs` | tri-state `ProbeReading{Command,Empty,Unavailable}` FAIL-CLOSED (`ProbeUnavailable` holds lock); `MatchScope::Argv0` default (closes `git log claude-code` overmatch); injected `ForegroundProbe`, fixtures-only; `$ZELLIJ/$TMUX/$STY` nested-mux WARN (not hard-fail). 129 tests. |
| T6.4 discoverability | `ll-glass/src/modules/hints/{bar,overlay,tour,view}.rs` | hints bar + `?` overlays + first-run `lattice up` tour (text-snapshot tested); **`ValidatedKeymapView`** newtype (private field, validating-ctor-only, `Deref`-immutable) — `render_hints_bar`/`render_overlay` require it; reads `ResolvedKeymap` as injected view-model (no `ll-cli` dep, wasm32-wasip1 closure preserved). 108 tests. |

## 2 · The Lane-3 TOCTOU closure (the phase's load-bearing security seam)

Round-1/2 defenses (`symlink_metadata` refusal + atomic temp+rename + parent containment via
`canonicalize`+`starts_with`) were all **path-based check-then-use** — every guarded `std::fs` call
re-resolved `base_dir.join(...)`, so a local attacker could swap `.lattice`/`keymap` for a symlink
strictly between a check and the call it guarded, redirecting the write outside `base_dir` (a
repo-write → arbitrary-file-write escalation, e.g. clobber `~/.bashrc`). The cross-family SHO flagged
this three times; path-based checks fundamentally cannot close it.

**As-built (r3):** `open_keymap_dir(base_dir) -> OwnedFd` opens `base_dir` then walks `.lattice → keymap`
via `rustix::fs::openat(.., O_DIRECTORY | O_NOFOLLOW)` (creating with `mkdirat`, EEXIST-tolerant). A
symlinked component is refused → `ProfileError::UnsafeTarget`. `read_toml`/`write_toml`/
`create_temp_exclusive`/`remove_if_present` are all `*at`-relative to the ONE pinned `keymap_fd`:
temp via `openat(CREATE|EXCL|NOFOLLOW)`, publish via `renameat(keymap_fd, tmp, keymap_fd, name)`,
delete via `unlinkat`. Because operations go through the held fd (an inode), renaming the *name*
afterward cannot redirect them. The path-based `assert_parent_contained` was deleted. Marquee test:
open the fd → swap `.lattice` for a symlink → write through the *already-held* fd → the write still
lands in the original directory. `rustix` 0.38 (already in `Cargo.lock` 0.38.44; cargo-deny-clean;
its `unsafe` is internal — zero `unsafe` in `#![forbid(unsafe_code)]` ll-cli).

## 3 · GATE-LL-NAV acceptance A1–A8 (all mechanically covered + cross-family source-verified)

A1 focus-next-pane never emitted (scanner extended) · A2 no free-form action string (closed enum,
compile_fail-pinned) · A3 deterministic targeting (proptest) · A4 conflict report names exact chords ·
A5 autolock engage/release on fixtures + nesting warned (+ probe-fail fail-closed) · A6 nav verbs
POSITIVELY delegate (no PENDING false-green, P5-3 law) · A7 breadcrumb receipt, dry-run receiptless ·
A8 session_guard every emit + stellar-bee refused.

## 4 · Ritual receipts

CONDUCT (3 decisions adopted) → BUILD `wf_2e5fea6a-35a` (6 agents/0 err/~71m, +523 tests, zero-fix
assemble, forge-tester audit GREEN) + 3 forge-debugger remediations → RE-GATE main-loop independent
(6235→6308→6327→**6331**/0/3, +wasm) → PULSE ARCHISTRATOR `wf_b0b7d5d5-f71` FULL GREEN (5/5 lanes,
2/2 judges, WFE2 #53–57) → JUDGE live cross-family SHO **48→60→66→86/SEAL-OK** → SEAL
`GATE-LL-NAV-0001-pass.json` (`0866cda9`, chained off `748d6956`).

## 5 · Residuals & Luke @ 0.A doors

- **Lane 1 (ACCEPTED-WITH-LUKE-DOOR):** `ll_agent::authority::precedence::Decision` keeps `pub`
  fields = forgeable by a same-process caller. P6 nav consumes `SendPermit` IDENTICALLY to the
  already-sealed P4/P5 crates and is judge-confirmed **preview-only (zero live emit path)**. The full
  guardrail (sealing `Decision` construction) edits **P4-SEALED** `precedence.rs` → Luke's
  P4-authority-hardening door, not a P6 blocker. `nav.rs` adds the `acquire_send_permit_from_authority`
  paved-road for the future live-wiring phase.
- **Standalone push** (both remotes) of the P6 dirty tree — HEAD `8e438f5`, all P6 work uncommitted
  per HEAD-pin discipline. Luke's one-way door.
- **`ll-daemon` Cargo.toml** `ll-agent` dev→prod promotion (mechanical; cycle-verified-absent).
- Pre-existing unrelated `cmd/skill.rs` env-var test flake (0/15 repro, outside P6 scope).
