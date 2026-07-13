# Zenguard Wave Critic — Cross-Family Gate Classification

- date: 2026-07-13
- role: Habitat `critic` (`claude-opus-4-6` role configuration; live pane reported `gpt-5.5-pro` runtime)
- dispatch: Tab 5, top-right, read-only task
- mutation authority: none
- completion marker: `ZENGUARD-WAVE-CRITIC-DONE`
- capture note: this is the bounded terminal tail returned by `fleet-ctl read`; the opening numbered point was outside the retained pane tail. Claims below were independently re-probed by Zenguard before use.

## Captured findings

2. **Chain data proves the dependency.** `gate-ll-8/GATE-LL-8-0001-pass.json:60` has `hash_prev = 7eb0ba28…` = 0001's `hash_self`. The walker (`scripts/fable_chain.py`) does not recurse into `superseded/`; live run: `verify gates/receipts` → **PASS — 58 receipts, linkage closed** *with 0001 in place*. Moving it flips that to FAIL.

3. **NEW CONFIRMED HIGH finding (live-run, not speculation):** the committed ignored test `real_repo_gate_ll_9_and_gate_ll_seal_resolve_healthy_after_the_hl_r5_receipt_re_cut` (`crates/ll-ultramap/src/extract/receipt.rs:7110`) **FAILS**: `got "gate-ll-9::chain-fork::2"` (assertion at `receipt.rs:7124`). Root cause: `resolve_chain_head` is per-gate local topology; 0002's `hash_prev 506c4218…` lives in **gate-ll-seal**, so both committed gate-ll-9 receipts are locally-unreferenced tips → ChainFork(2). gate-ll-seal itself resolves healthy. Zenguard independently reran this test with `RUSTUP_TOOLCHAIN=stable`; raw log `/tmp/zenguard-rm6-current.log`, SHA-256 `3feb6264679453393cbe6f74765aee741b2dd6d0207dedeaadbecc29ede55656`.

**Comparison:** teaching the extractor to honor `links:supersedes` is the faithful path because HL-R5 deliberately made supersession *chain data, not prose*. It modifies the grader, so the decision is already ratified but the implementation is GATE-disciplined P1 work: exact semantics must prevent a forged `supersedes` from demoting a real head, require committed-at-HEAD plus hash verification, use fresh receipts and outside-context review, and turn the red RM-6 test into the regression pin.

## AUTO versus GATE

| Task | Classification | Evidence |
|---|---|---|
| Refresh harness roster baseline while `loom-dependencies` is dirty | **GATE / refuse now** | baseline spans the manifest and genomes; dirty roster has extensive tracked/untracked drift. Refresh would make mutable state expected authority. |
| Commit untracked `agents/ZEN_AGENT_ROSTER.md` | **GATE** | no Git history; claims an owner/approval not independently established. |
| Clean five dirty Deep-Diff-Forge files | **GATE** | changes are deliberate backlink/privacy work; repository is divergent. Destructive cleanup would discard foreign work. |
| Close GitHub PR #2 | **GATE** | PR is stale relative to published branch, but `master` is pre-tranche and closure chooses the landing path. |

## Recommended waves

1. **Completed automatic verification:** fable verifier PASS/58 after rollback; ignored RM-6 test red; PR state inspected.
2. **Batched authority gate:** supersedes authority predicate; nested-repo disposition; Zen roster provenance; DDF history strategy; PR landing strategy.
3. **Post-gate execution:** implement typed committed-only supersession and make RM-6 green; remeasure clean roster baseline; commit acknowledged roster; reconcile/test DDF; update or replace PR with explicit supersession.

`ZENGUARD-WAVE-CRITIC-DONE`
