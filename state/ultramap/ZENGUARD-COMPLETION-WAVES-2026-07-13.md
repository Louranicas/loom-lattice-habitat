# Zenguard Completion Waves — ULTRAMAP and Save-Session Carriage

**Date:** 2026-07-13

**Campaign:** Zenguard ULTRAMAP security hardening, operational convergence, and save-session carriage

**Execution posture:** quality and evidence before speed; fail closed; preserve foreign work

**Current implementation seal:** post-remediation independent SOL SEAL at `f7d65d3`, no unresolved HIGH/MEDIUM
**Current operational status:** committed Policy A audit GREEN; broader campaign remains incomplete on external/foreign-owner gates

## North-star requirement

Produce an immutable, source-grounded ULTRAMAP audit whose implementation is independently security-sealed, whose committed receipt corpus resolves without ambiguity, whose quality gates are reproducibly green, whose artifacts are published identically to GitHub and GitLab, and whose remaining external/foreign work is never silently overwritten or self-certified.

## Permission envelope

### Allowed automatically

- Read source, Git history, receipts, manifests, tests, and local evidence.
- Edit and test files in `loom-lattice-habitat` when the change is a mechanical completion of already-ratified authority.
- Edit and test package-owned files in `pi-codex-habitat-harness` when attribution is unambiguous.
- Create campaign-local plans and verification receipts.
- Commit and push scoped, attributable changes to the already-authorized GitHub and GitLab branches.
- Run read-only DDF, roster, Git, Habitat, and PR probes.

### Never implied

- Deploy, restart, daemon start, service mutation, factory authorization, secret access, exploit execution, or network scanning.
- Discard, reset, amend, or absorb foreign dirty work.
- Select a receipt authority by timestamp or filename when the ledger itself is ambiguous.
- Refresh a trust baseline merely to make a failing test green.
- Close/merge remote PRs, delete untracked artifacts, or reconcile divergent branches without source-backed ownership or an explicit gate resolution.

## Status vocabulary

- **DONE:** validation executed and proof recorded.
- **IN PROGRESS:** active bounded work with no acceptance claim yet.
- **BLOCKED:** external authority, foreign work, or failed acceptance condition prevents safe continuation.
- **GATE:** sparse-signal decision requiring explicit authority or cross-family concurrence.
- **DEFERRED:** intentionally postponed without representing completion.

---

# Wave 0 — Ground truth, scope, and preservation

**Objective:** establish exact repository, service, evidence, and authority state before mutation.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W0.1 | Verify `loom-lattice-habitat` HEAD, branch, remotes, and dirt | DONE | HEAD `15adb448f145c2846ab0ab4a3001415be39ce947`; GitHub and GitLab refs match; only caches and historical adversarial reports untracked. |
| W0.2 | Verify `pi-codex-habitat-harness` HEAD, remotes, and dirt | DONE | HEAD `a0b3af43046a134021b8fd136e53e32fff1b4b56`; GitHub/GitLab match; new untracked `agents/ZEN_AGENT_ROSTER.md` identified and preserved. |
| W0.3 | Verify ORAC preservation boundary | DONE | Exactly two pre-existing modifications remain: `CLAUDE.local.md` and `orac-sidecar-vault/lukes-scratchpad-orac-sidecar-vault.md`; neither was touched. |
| W0.4 | Verify live Habitat state | DONE | ORAC HTTP 200, Grade A, RALPH gen 51,558, fitness 0.7234; PV2 HTTP 200, one sphere, Solo, `r=1.0`; ORAC field view `r=0.5`. |
| W0.5 | Verify independent security evidence hashes | DONE | Final SOL artifact SHA-256 `a84ffe0536df0710cf53564ccb3e258b33b87b40c54086ac74e6e0436f7eca18`. |
| W0.6 | Freeze non-goals and foreign-work boundaries | DONE | No deploy/restart/factory mutation; ORAC and unrelated workspace dirt excluded. |

**Wave acceptance:** every later task has a named repository, owner boundary, validation command, and non-goal. **PASS.**

---

# Wave 1 — ULTRAMAP implementation security closure

**Objective:** eliminate mixed-snapshot, false-green, parser ambiguity, subprocess, and resource-amplification defects.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W1.1 | Canonical Git repository-root pinning | DONE | `RepoAt::discover` uses absolute `--show-toplevel`; nested-repository regression passes. |
| W1.2 | Pinned commit and typed object authority | DONE | strict `ls-tree -z`; only `100644`/`100755` blobs accepted; symlink/gitlink/type confusion refused. |
| W1.3 | Harden ambient Git execution | DONE | trusted absolute Git binary; Git config and `GIT_TRACE*` neutralization; bounded pipes; wall-clock deadlines. |
| W1.4 | Strict diff and tree grammars | DONE | terminal NUL required; strict UTF-8 and arity; canonical status grammar; entry ceilings enforced before retention. |
| W1.5 | Committed-only extraction for all five Versioned surfaces | DONE | Code, Just, Runbook, Receipt, and Census audit paths derive from one pinned commit. |
| W1.6 | Receipt integrity false-green closure | DONE | committed duplicate ID/hash, fork, ambiguous head, and `hash_self` failures now hard-error. |
| W1.7 | Bounded batch object ingestion | DONE | Code and committed Receipt use one typed inventory plus hardened `cat-file --batch`; O(files) Git spawning removed. |
| W1.8 | Committed Code self-inclusion purity | DONE | audit-grade self-inclusion reads committed source and committed enabling receipt; mutable receipt paths cannot toggle coverage. |
| W1.9 | `--since` authority hardening | DONE | candidate must resolve to full commit and be an ancestor of pinned HEAD; tree/blob/unrelated candidates refused. |
| W1.10 | Independent acceptance review | DONE | five fresh cache-bypassed SOL lanes and macro judge returned SEAL; zero unresolved HIGH/MEDIUM. |

**Wave acceptance:** implementation security seal exists and all raised HIGH/MEDIUM findings are closed with tests. **PASS.**

---

# Wave 2 — Quality gates, publication, and carriage

**Objective:** prove implementation quality, publish attributable commits identically, and ship evidence-grounded checkpoint carriage.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W2.1 | Rust check | DONE | `cargo check -p ll-ultramap -p ll-cli` passed. |
| W2.2 | Strict Clippy | DONE | `cargo clippy ... -- -D warnings` passed. |
| W2.3 | Pedantic Clippy | DONE | `cargo clippy ... -- -D warnings -W clippy::pedantic` passed. |
| W2.4 | All-target tests | DONE | ll-cli 1,294 pass / 1 ignored; ll-ultramap 1,932 pass / 6 ignored; auxiliary 13+32+20+25+13; freshness 31; kill 51 pass / 1 ignored. |
| W2.5 | Production risk scan | DONE | zero production `unsafe {`, `.unwrap()`, and `.expect()` in scoped hardened files. |
| W2.6 | Independent no-mistakes review/fix cycle | DONE | review and documentation fix commits integrated; checks passed. |
| W2.7 | Publish ULTRAMAP remediation | DONE | commit `15adb448f145c2846ab0ab4a3001415be39ce947`; both remotes verified identical. |
| W2.8 | Implement Zenguard save-session carriage | DONE | supplied fields remain authoritative; omissions are evidence-derived; unresolved session-ID conflict stops before writes. |
| W2.9 | Validate save-session carriage | DONE | TypeScript typecheck and focused regression pass. Full suite: 37 pass / 1 roster-baseline mismatch, honestly retained. |
| W2.10 | Publish carriage | DONE | commit `a0b3af43046a134021b8fd136e53e32fff1b4b56`; GitHub/GitLab verified identical. |

**Wave acceptance:** scoped source and carriage are committed, pushed to both remotes, and backed by raw gate evidence. **PASS, with the roster mismatch routed to Wave 4.**

---

# Wave 3 — Receipt-corpus convergence

**Objective:** restore a unique committed authority view without weakening the extractor’s fail-closed integrity contract.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W3.1 | Reproduce operational block on committed tree | DONE | `lattice ultramap audit --since <ancestor> --json` exits 2 at `gates/receipts/gate-ll-9`: two candidate heads. |
| W3.2 | Inventory both heads and provenance | DONE | `0001`: hash `7eb0ba…`, predecessor G7 `c42a59…`; `0002`: hash `8ede88…`, predecessor GATE-LL-SEAL `506c42…`, explicit `links:supersedes 0001`. |
| W3.3 | Verify prior adjudication | DONE | `STATUS.md` and commit `fc5c1c8` record Luke-signed HL-R5 re-cut; 0002 is the authority-bearing successor and forked original is preserved under `superseded/`. |
| W3.4 | Obtain cross-family classification of the minimal corpus repair | DONE | Claude Critic reproduced the red ignored RM-6 test and proved moving `0001` breaks canonical fable linkage closure. Marker: `ZENGUARD-WAVE-CRITIC-DONE`. |
| W3.5 | Test the byte-preserving move under its mandatory verifier condition | DONE / REFUSED | Move preserved SHA-256 `e04e147f…` and Git blob `ec76f676…`, but `fable_chain.py verify` failed: GATE-LL-8 predecessor `7eb0ba…` became dangling. Move immediately rolled back; verifier restored to PASS/58. |
| W3.6 | Reject deletion/rename and unsafe generic interpretation | DONE | receipt bytes and paths must remain; normalized strings/prose/timestamps cannot acquire authority. Live extraction remains unchanged. |
| W3.7 | Draft fail-closed committed-only supersession architecture | DONE | Zenguard draft plus stacked architecture/review/harness lobe isolated one generic authority decision and a strict typed reducer. Initial architecture artifact SHA-256 `2b04d7239e6b361c6f5330619b10e239a6c8a72d253bb4a4dfbb9cca2d376b07`. |
| W3.8 | Ratify generic superseder authority predicate | DONE — POLICY A | Operator explicitly ratified committed + byte-exact hash-valid + same-gate object link as sufficient authority on 2026-07-13. External signature/allowlist remains the documented RISK-012 upgrade path, never a gate-specific exception. |
| W3.9 | Implement committed-only candidacy overlay and preserve corpus authority | DONE / post-review remediation complete | Typed raw-link parser, canonical directory binding, source-current-head rule, full target-lineage verification, non-transitive authority, cycle/multi-superseder refusal, and candidate-only suppression implemented. Live extraction unchanged. Newly exposed spike duplicate IDs were corrected by byte-preserving four unsealed inputs under `spike/inputs/`; sealed `spike-chain.json` remains sole direct authority. Initial review found case-alias, transitive-source, and hidden-target-ancestry defects; a later review found a plain-string→typed-object normalized-hash collision. All are regression-pinned and remediated. Supersession sources now require exact raw Method A or local ordered Method C; normalized Method B alone cannot authorize. |
| W3.10 | Run receipt, spike, fable, Rust, and live-regression gates | DONE | Policy A focused suite green; spike selftest 39/39; spike receipt tests 64+21; fable PASS/58; pedantic Clippy PASS; ll-ultramap 1,954 pass / 6 ignored plus freshness 31 and kill 51 pass / 1 ignored; ll-cli 1,294 pass / 1 ignored plus 13+32+20+25+13. The relevant ignored real-repository Policy A test passed separately. |
| W3.11 | Commit scoped repair to establish immutable audit input | DONE | `002c907` implements Policy A and spike authority depth; `fa2bb99` adds extension-chain verification; `e0261c1` isolates insertion-order handling locally; `f7d65d3` binds supersession authority to raw receipt bytes. Only attributable paths were committed; caches/reports/ORAC excluded. |
| W3.12 | Run real committed audit and fresh outside-context seal | DONE | Campaign-base audit from `5ceb80a` to `f7d65d3`: exit 0, `is_green=true`, reciprocal, 12,300 edges, 26,833 anchors, zero dangling/tombstones/red breaks. Initial outside-context review `a2c575…` correctly BLOCKED the representation collision; post-remediation artifact `249f3f…` returned PASS/PROCEED with four accepted lanes and no unresolved HIGH/MEDIUM. |
| W3.13 | Push and verify both remotes | DONE | Scoped branch publication used non-force pushes. Local, GitHub, and GitLab branch refs were read back byte-identical; the remote read-back receipt is mirrored outside this repository to avoid a self-referential commit hash. |

**Wave acceptance:** one unambiguous committed authority path, real campaign-base audit green, independent exact-HEAD receipt, and dual-remote publication verified. **PASS.**

---

# Wave 4 — Habitat roster baseline and save-session full-suite closure

**Objective:** make the harness baseline test green only after the external Habitat roster is ratified and stable.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W4.1 | Reproduce baseline mismatch | DONE | current measured hash `ace2e377…`; expected `a83b437a…`; 82 files measured; none missing. |
| W4.2 | Determine whether failure is harness defect or real external drift | DONE | real drift: `loom-dependencies` is a nested dirty repo with manifest/persona/tool-cluster changes; test correctly refuses baseline match. |
| W4.3 | Refuse baseline refresh as a test-only greenwash | DONE | expected hash must not be changed while external authority is dirty/unratified. |
| W4.4 | Attribute Zenguard persona files separately from foreign loom-dependencies work | BLOCKED / foreign mixed tree | requires file-by-file ownership and manifest-hunk separation; no blanket commit. |
| W4.5 | Validate both persona registries | BLOCKED on W4.4 | run persona, cluster, policy, and vault validators in each nested repository. |
| W4.6 | Commit/push attributable registry changes per nested repo | GATE | nested repos are independently versioned and carry substantial foreign modifications. |
| W4.7 | Refresh harness baseline from a clean, ratified external roster | BLOCKED on W4.6 | recompute hash only after clean source commit and independent review. |
| W4.8 | Rerun complete harness suite | BLOCKED on W4.7 | acceptance: 38/38 pass. |

**Wave acceptance:** external roster clean and ratified; expected/current hashes equal; harness full suite 38/38. **NOT YET MET.**

---

# Wave 5 — Deep-Diff-Forge GATE-20 restoration

**Objective:** restore a clean DDF judge substrate without discarding foreign work or rewriting divergent history.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W5.1 | Verify engine function | DONE | DDF v0.2.0 self-test passes. |
| W5.2 | Verify dirty/divergent state | DONE | five modified files; local branch ahead 15 and behind 3 versus GitLab. Engine state `available_dirty`. |
| W5.3 | Classify five modifications | DONE | three documentation backlink additions plus test-only label de-identification; ownership predates this wave and is not assumed. |
| W5.4 | Preserve foreign work | DONE | no reset, stash, amend, rebase, or cleanup performed. |
| W5.5 | Reconcile branch divergence | GATE | requires owner-approved merge/rebase strategy; no force push. |
| W5.6 | Commit or retract the five local modifications | GATE | only after ownership and intent are confirmed. |
| W5.7 | Run DDF quality/self-tests on clean reconciled HEAD | BLOCKED on W5.5-W5.6 | acceptance: clean Git state and self-test pass. |
| W5.8 | Re-review final ULTRAMAP patch through clean DDF | BLOCKED on W5.7 | acceptance: semantic parse without fallback and GATE-20 green. |

**Wave acceptance:** DDF clean, reconciled, self-test green, and final patch reviewed from that clean engine. **NOT YET MET.**

---

# Wave 6 — PR, generated artifacts, and repository hygiene

**Objective:** remove ambiguity without deleting evidence or changing remote state silently.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W6.1 | Inventory open PRs | DONE | GitHub PR #1 and no-mistakes-created PR #2 are open. |
| W6.2 | Prove PR #2 state relative to published branch | DONE | PR #2 head `490f036` is stale: its three no-mistakes commits are patch-identical to `ccde9f8`/`634812a`/`67cf9e7`, while published branch adds later gate/security work through `15adb448`. It remains the only focused ULTRAMAP landing path to `master`, so closing without replacement is not automatically safe. |
| W6.3 | Select PR landing strategy | GATE / remote mutation | options: update PR #2 with final scoped commits; replace it with a new focused branch/PR; or close with an explicit superseding PR citation. Do not silently close. |
| W6.4 | Classify `agents/ZEN_AGENT_ROSTER.md` | DONE-PARTIAL | untracked, created 2026-07-13 19:37, no Git history; content claims operator approval not independently established from repository history. Preserve. |
| W6.5 | Decide roster artifact disposition | GATE | commit only with provenance/owner confirmation; otherwise remove only with creator confirmation. |
| W6.6 | Keep caches and adversarial reports out of scoped commits | DONE | untracked `__pycache__` and `rj`/`sho` reports remain excluded. |
| W6.7 | Optional ignore-policy update | DEFERRED | only if generated caches recur and repository owner approves `.gitignore` change. |

**Wave acceptance:** no redundant remote review, no unexplained generated artifact, no foreign evidence deleted. **NOT YET MET.**

---

# Wave 7 — Activation, persistence, and final executive seal

**Objective:** activate the amended command surface and leave a durable, honest handoff.

| ID | Subtask | State | Validation / proof |
|---|---|---:|---|
| W7.1 | Reload Pi extension/skill registry | OPERATOR ACTION | `/reload`; cannot be represented complete until live command behavior is re-probed. |
| W7.2 | Probe empty-argument `/save-session` delegation | BLOCKED on W7.1 | acceptance: prompt contains Zenguard carriage and no form-loop instruction. |
| W7.3 | Verify ORAC preservation one final time | DONE-to-date | exactly two pre-existing modifications remain. Recheck at campaign close. |
| W7.4 | Update campaign evidence receipt with final corpus/DDF state | BLOCKED on Waves 3 and 5 | no premature campaign-green claim. |
| W7.5 | Create final checkpoint only on explicit save request | DEFERRED | save-session remains separate; no implicit persistence write. |
| W7.6 | Publish final executive report | BLOCKED on all acceptance gates | include completed proof, unresolved gates, remote SHAs, audit result, and Habitat snapshot. |

**Wave acceptance:** live carriage activated and verified; final evidence names every degraded substrate honestly. **NOT YET MET.**

---

# Decision ledger

| Decision | Classification | Current resolution |
|---|---|---|
| Preserve ORAC’s two modifications | AUTO, source-confirmed | preserve; never include in this campaign. |
| Keep committed Receipt failures hard | AUTO, independently security-sealed | fixed invariant; never weaken to obtain green. |
| Move `gate-ll-9/0001` under `superseded/` | REFUSE | canonical verifier proves this severs GATE-LL-8 linkage; attempted conditionally and fully rolled back. |
| Add committed-only typed `links:supersedes` candidacy semantics | RATIFIED / IMPLEMENTED | Policy A explicitly authorized 2026-07-13; strict same-gate, current-head, non-transitive, hash/lineage-verified candidate overlay; RISK-012 records repository-commit trust. |
| Refresh harness baseline while `loom-dependencies` is dirty | REFUSE | would greenwash real drift. |
| Commit dirty nested persona registries | GATE | mixed foreign changes and independent repositories. |
| Reconcile dirty/divergent DDF branch | GATE | history strategy and ownership required. |
| Close GitHub PR #2 | GATE | remote state change after redundancy proof. |
| Commit/delete `ZEN_AGENT_ROSTER.md` | GATE | untracked foreign artifact with unverified approval claim. |
| Deploy/restart/arm factory | BLOCK | outside campaign authority. |

---

# Global acceptance rule

The campaign is complete only when all of the following are simultaneously true:

1. Independent implementation security seal remains valid for the final source.
2. `cargo check`, strict Clippy, pedantic Clippy, and all-target tests pass from the final committed tree.
3. Real `lattice ultramap audit` exits 0 with `is_green=true` over one pinned committed snapshot.
4. Receipt corpus has one unambiguous authority path; superseded evidence remains preserved.
5. DDF GATE-20 runs from a clean, reconciled engine.
6. Save-session full suite is 38/38 against a clean, ratified external roster.
7. Every scoped commit exists identically on GitHub and GitLab.
8. ORAC still has exactly its two untouched foreign changes.
9. No deploy, restart, arming, secret read, exploit execution, or unrelated cleanup occurred.
10. Final report distinguishes implementation seal, operational audit state, and campaign/deployment state.

Until every predicate is true, status remains **implementation-sealed / campaign-incomplete**, never green by assertion.
