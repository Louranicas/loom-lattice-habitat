# GATE-LL-NAV — P6 Navigation & Profiles — SEALED (hermetic-GREEN) · S1009365 · 2026-07-08

**Verdict: PASS.** Chain receipt `GATE-LL-NAV-0001-pass.json` (`fable.receipt.v1`),
hash-chained `genesis → 4534022d (G2) → 4574ec16 (G3) → 671d37db (G4) → 748d6956 (G-OPS) → 0866cda9 (G-NAV)`.
Real seal receipt; `hash_self` computed by the documented, mechanically-reproducible GATE-LL-4/OPS
method (verified reproducible at mint: recompute == stored).

## What sealed

P6 Navigation & Profiles — muscle-memory preservation + discoverability — under the full
organ-triad ritual **CONDUCT → BUILD → RE-GATE → PULSE → JUDGE → SEAL**, fail-closed:

- **CONDUCT** 3 P6-entry decisions adopted as-recommended (nav via daemon SendPermit; keymap SSOT in
  ll-cli; acceptance A1–A8). Lease `lease.ll.p6` claimed, HEAD pinned `8e438f5`.
- **BUILD** forge `wf_2e5fea6a-35a` (6 agents, 0 errors, ~71m): T6.1 → T6.2 → {T6.3 ∥ T6.4} →
  zero-fix assemble → forge-tester audit GREEN. **+523 tests.**
- **RE-GATE** main-loop independent (6235 → 6308 → 6327 → **6331**); check / clippy `--all-targets`
  -D / pedantic / test / wasm32-wasip1 (glass-spine+navigator+ll-glass) all exit 0, PIPESTATUS-gated.
- **PULSE** ARCHISTRATOR `wf_b0b7d5d5-f71` FULL GREEN (width 5, 5/5 lanes, 2/2 outside judges,
  chimera clear; WFE2 #53–57; hopf 5; LCM anchored).
- **JUDGE** live cross-family SHO (headless pi 0.80.3, GPT-family): **FAIL/48 → FAIL/60 → FAIL/66 →
  PASS/86/SEAL-OK** across 3 remediation rounds.
- **SEAL** this receipt.

## T6.1–T6.4 seal criteria

- **T6.1 ll-cli keymap SSOT** — 5 packs as data; `profile detect` (env>config>default, injected
  EnvReader); `keymap conflicts --editor` names EXACT colliding chords (A4); apply/revert
  single-level-undo, receipts via existing `ll-core` ReceiptChain seam. 174 tests.
- **T6.2 ll-daemon action grammar** — closed `NavAction{GoToTab|MoveFocus|FocusSlotChord}`, **NO
  `Passthrough(String)`** (compile_fail-pinned, A2); `ZellijActionSubstrate` sibling of the pipe
  substrate; **SendPermit ruling-3036 sole actuation gate**; session_guard every emit + stellar-bee
  refusal (A8); breadcrumb receipt via one writer, dry-run receiptless (A7); `ll-gate` scanner
  extended so `focus-next-pane` is never emitted any spelling (A1); nav CLI **preview-only**. 112 tests.
- **T6.3 ll-agent autolock** — LockManifest data + **tri-state `ProbeReading` FAIL-CLOSED** (probe
  Unavailable holds the lock; only positive Empty releases, A5); `MatchScope::Argv0` closes substring
  overmatch; injected ForegroundProbe, fixtures-only; nested-mux WARN. 129 tests.
- **T6.4 ll-glass discoverability** — hints bar + `?` overlays + first-run tour (text-snapshot);
  **`ValidatedKeymapView` newtype makes validation non-bypassable by TYPE** (render requires it);
  reads ResolvedKeymap as injected view-model (no ll-cli dep, wasm closure preserved). 108 tests.

## Fail-closed, proven load-bearing a FIFTH phase

The live cross-family SHO caught a **repo-write → arbitrary-file-write TOCTOU escalation** (Lane 3,
`profiles/store.rs`) that the in-workflow forge-tester, the same-family build judge, AND two
remediation rounds all missed. It was terminated **structurally**: store.rs rewritten fd-relative
(`rustix` 0.38 `openat`/`renameat`/`unlinkat`/`O_NOFOLLOW` through ONE pinned keymap dirfd; path-based
`assert_parent_contained` deleted). The check-then-use race is closed by construction — no path is
re-resolved after the fd is pinned; the marquee test swaps `.lattice` for a symlink *after* fd-open
and proves the write still lands in the original inode. `rustix` was already in `Cargo.lock` 0.38.44
(cargo-deny-clean, lock unchanged), zero `unsafe` in `#![forbid(unsafe_code)]` ll-cli.

Score arc **48 → 60 → 66 → 86**; each remediation independently main-loop RE-GATED + RE-JUDGED.
Lane 5 (Glass false-chords) closed by type; Lanes 1 (Decision-forgeability) + 4 (autolock) closed /
accepted. The P2/P3/P4/P5 fail-closed lesson compounded a fifth campaign.

## Luke @ 0.A doors (not builder-owned)

1. **Push `loom-lattice-habitat` standalone both remotes** — HEAD `8e438f5` + the P6 dirty tree
   (all P6 work is uncommitted per HEAD-pin discipline). Standalone-repo-push-standalone-only.
2. **P4-authority-hardening residual (Lane 1):** make `ll_agent::authority::precedence::Decision`
   non-forgeable (seal its construction / `pub(crate)` fields) so a same-process caller cannot
   hand-build a `send_permitted=true` Decision. Edits P4-SEALED `precedence.rs` — a design decision
   for Luke, out of P6 scope. Nav is preview-only today (zero live emit), so this is defense-in-depth
   for the future live-wiring phase, not a live vuln.
3. **Receipt-vs-tree note:** this receipt records **6331** tests (RE-GATE #4, the sealed tree).
4. **GATE-LL-NAV live-lane** (attended) if/when nav is wired to live actuation.

Anchors: campaign ledger `state/loomlattice/campaign-ledger.md` (S1009365 chronology) · verdicts
`state/loomlattice/sho-p6-{verdict,reverdict,reverdict2,reverdict3}.md` · as-built `DESIGN_P6.md`.
