# DESIGN_P8 — Hardening + Session-Restore + Seal Assembler (as-built) · S1009367 · 2026-07-09

> Phase P8 of LL-GENESIS. Chains off P7 (`GATE-LL-6 7b979aee`, `GATE-LL-7 c42a598b`).
> Conducted under the organ-triad ritual CONDUCT → BUILD → RE-GATE → PULSE → JUDGE → SEAL, fail-closed.
> Spec: `loom-lattice/SPEC_p6-p8-completion-and-seal_LL20260707.md` · Ledger: `state/loomlattice/campaign-ledger.md`

## Scope (D1–D7, ratified by the conductor at spine seq 3046)

| Task | Deliverable | Home |
|---|---|---|
| T8.1 (D1) | STRIDE pass — 5 surfaces × 6 categories = 30 checks + secrets scan + envelope red-team | `crates/ll-gate/src/stride.rs` |
| T8.2 (D2) | `lattice.snapshot.v1` round-trip + type-enforced non-mutating `watch` lane | `crates/ll-daemon/src/persist{.rs,/fdio.rs,/snapshot.rs,/watch.rs}` |
| T8.3 (D3) | perf budgets (hermetic) + 30-min soak (live lane) | `benches/`, `scripts/soak.sh` |
| P8-3 (D4) | `just seal` — GATE-LL-SEAL assembler | `scripts/seal.sh` |
| P8-5 (D5) | `just security-gate` — GATE-LL-9 mechanical gate | `scripts/security-gate.sh` |
| P8-6 (D6) | evolution apply glue: design + typed thread, armed-apply structurally absent | `crates/ll-evolution/src/apply_thread.rs` |
| P8-8 (D7) | vendored `gates/gate-map.snapshot.toml` + reconcile check | `scripts/seal-reconcile.sh` |

Three conductor amendments were load-bearing:

- **A1 — write-less judges never author.** `forge-tester` / `forge-security-architect` /
  `agent-claim-verifier` have no write tools; T8.1 and T8.3 were built by `forge-rust-coder-v4`
  and judged from outside. (The P7 T7.3 routing scar, not repeated.)
- **A2 — `just seal` seals a working-tree COPY, not `git clone` of pinned HEAD.** HEAD is pinned at
  `8e438f5` and every phase P5–P8 is uncommitted (Luke's push door), so a `git clone` would seal an
  empty phase. `seal.sh` rsyncs the working tree (minus `target/`, `.git/`) into a fresh
  `CARGO_TARGET_DIR` and an isolated CWD, and the receipt carries honesty fields
  `fresh_clone=false`, `mechanism`, `base_head`, `tree_digest`, `at_seal_test_count`. Re-cut as a
  true clone when Luke pushes.
- **A3 — single gate-map lineage.** corpus SSOT ≡ `gates/gate-map.snapshot.toml` ≡ ll-comms
  `receipt_coverage/expected.rs`. No third truth.

## GATE-LL-8 — session-restore (`ll-daemon`)

`lattice.snapshot.v1` round-trips byte-stable over fixtures. The `watch` lane is
**non-mutating by type**, not by discipline: its loop returns `Result<Infallible, WatchError>`,
so a mutation path cannot be written without changing the signature. Writes are fd-relative
(`openat`/`O_NOFOLLOW`/`renameat` via safe `rustix` wrappers) — the FS-TOCTOU scar class that
the cross-family judge has now caught in **seven** consecutive phases.

## The Path C seal-lineage ruling (S1009370, Luke @ 0.A) — the schema-split unknown, resolved

The campaign's P0–P7 gate seals are `fable.receipt.v1` — a hand-minted sha256 hash **forest**
(main spine genesis→G2→G3→G4→G-OPS→G-NAV→G6→G7, tip `c42a598b`; GATE-LL-0 and the spike carry
their own genesis-rooted sub-chains; RECEPTION branches off G3) — while the `lattice` binary's
`verify --chain` parses only the separate `lattice.receipt.v1` runtime schema. The P8 seal
machinery as first built targeted the lattice schema and therefore **could never have verified
the real lineage** (latent defect, found and fixed in-session, disclosed). Luke ruled Path C:
the canonical P8 seal CONTINUES the fable lineage. `scripts/fable_chain.py` is the ONE fable
gate-lineage writer+verifier (method validated byte-exact against all 40 pre-P8 receipts;
tamper + dangling-prev + overwrite all refuse; field-order drift guard). A parallel
genesis-rooted lattice-schema seal built by a peer seat (grok worktree) was superseded by this
ruling; its gate-green/daemon/soak results were reused as evidence, its receipts were not.

## GATE-LL-9 — the judge-seat security gate (`scripts/security-gate.sh`)

This gate **never grades security itself** (law 14). The verdict CONTENT stays the live
cross-family SHO's. The script proves only mechanical preconditions, and refuses otherwise:

1. the GATE-LL-9 receipt exists, declares `schema == "fable.receipt.v1"`, survives
   `fable_chain.py verify` over the whole receipts forest (hash_self recompute + linkage
   closure), and carries `hash_prev` **equal to the real GATE-LL-7 receipt's `hash_self`** —
   the lineage pin: a genesis-rooted or off-lineage receipt can never satisfy this gate.
   Trust-model shift disclosed in-header: a fable hash is hand-computable by construction, so
   (b.4) makes **no writer-authentication claim** (the retired lattice check's claim); it
   proves untampered + provably-continues-the-chain, and authorship stays law-14 process-trust;
2. its evidence states Critical/High **= 0** explicitly, never inferred from `verdict == "pass"`;
3. its `live_cross_family_sho` provenance value classifies **exactly once**, before any acceptance
   path, and only `cross-family` may proceed. `same-family` / `single-family` / `honest-degraded`
   exit distinctly HONEST-DEGRADED — PASS is structurally impossible, because every
   resolve/hash/verdict sub-check lives *inside* the `cross-family` arm;
4. the receipt's `live_cross_family_sho_source` pointer resolves by **content and location**
   (basename only, canonicalized, must live inside this repo's own `state/loomlattice/`, must not
   be a symlink);
5. the artifact's sha256 is independently recomputed and must match the receipt's claim; and
6. the artifact's **own terminal `VERDICT:` line** must read PASS/SEAL-OK — a receipt's
   self-declared `--verdict pass` can never launder an artifact that says FAIL.

Steps 5 and 6 derive from **one** fd-pinned read (`ll_read_file_once_b64`): the bytes are
base64-encoded *inside* the redirection and both the hash and the verdict line are decoded from
that single in-memory buffer, so the file is never re-opened by pathname and there is no second
open to race.

## GATE-LL-SEAL — the assembler (`scripts/seal.sh`)

`(a)` rsync working-tree copy → `(a.1)` whole-tree symlink scan (any hit ⇒ `exit 2 SealRefused`,
naming link + target) → `(b)` tree digest → `(c)` all 14 `[mvp].hermetic_gates` individually
runnable under `just gate-stack` → `(d)` whole-forest `fable_chain.py verify` INSIDE the copy
(helper + receipts both the copy's own) → `(e)` the copy's own `security-gate.sh` → `(f)`
`at_seal_test_count`, then the mint: GATE-LL-SEAL via `fable_chain.py mint` chained off the
real GATE-LL-8 receipt, followed by a whole-forest re-verify (the receipt is removed if the
tree fails to verify after the mint). Any step fails ⇒ `exit 2 SealRefused`.

## Honest residuals (risk register, not seal-blocking)

- **RISK-001** latent `socket::bind` (carried from P7).
- **RISK-002** log echo of `live_cross_family_sho_detail` — LOW, closed. No machine decision reads
  that log (`seal.sh` gates on the **exit code**), and writing `detail` presupposes receipt-write
  access; closed anyway at the sink via `ll_sanitize_for_log`, and the *class* is pinned so a twin
  fails the selftest rather than shipping.
- **RISK-003** `at_seal_test_count` recorded the **last crate** (146), not the workspace total
  (6975 across 18 crates) — found in the main loop, **pre-mint**, in the very field whose comment
  claimed to close the P5 receipt-vs-tree-drift scar. Also discarded cargo's exit status. Both
  closed; `--lib` scope (6975) is disclosed in-code as deliberately narrower than the 4-stage
  gate's `cargo test --workspace` (7732), and is not to be reconciled with it.
- `profiles/store.rs:264` `TMP_NAME_COUNTER` race — frozen surface; mitigated (disclosed, not
  hidden) by `.cargo/config.toml` `RUST_TEST_THREADS = "1"`.
- **RISK-004** gate-map `required_receipts` prose still says `lattice.receipt.v1` in three rows
  while the as-built (Path-C-ratified) gate seals are fable — LOW docs drift, deferred: the
  wording is coupled by `seal-reconcile.sh` leg 1 to the corpus SSOT **and** a Rust fixture
  (`ll-comms` `expected.rs`), so all three mirrors must be amended together post-seal.
- **GATE-LL-1 late mint (disclosed):** P1's hermetic lane was GREEN since S1009359 but carried
  only a STATUS.md (the P1 conductor withheld a chain receipt pending the live burn-in lane).
  `GATE-LL-1-0001-pass.json` was minted at P8 closeout under Luke's proceed, applying the
  split-gate convention (hermetic-pass + live lane disclosed OPEN as a `live_requirement`),
  with a `late_mint_disclosure` evidence entry and STATUS.md preserved verbatim beside it.
- **G6 similarity audit: HONEST-DEGRADED.** Herdr source is absent from this workspace, so no
  similarity verdict was issued in either direction. Internal provenance only: `ll-agent`,
  `ll-navigator`, `ll-protocol` each declare clean-room / spec-mediated origin. Never fabricated.

## Luke @ 0.A doors

- push `loom-lattice-habitat` standalone to both remotes (HEAD `8e438f5`; P5–P8 all uncommitted);
  once pushed, re-cut GATE-LL-SEAL as a **true fresh clone** and drop `fresh_clone=false`.
- GATE-LL-SEAL **live** lane: 30-min soak + burn-in (`zellij --session ll-burnin
  --new-session-with-layout layouts/gold-11.kdl`) — irreducibly attended.
- `precedence::Decision` P4-authority hardening (carried from P6).
- `factory.authorize.loomlattice-evolution` remains **UNSET** (read-never-write). P8-6 is design +
  types only; armed-apply is *structurally* absent, and GATE-LL-10 stays post-MVP armed-only.

## The seal, as minted (2026-07-10, S1009370)

Full chain, one unbroken fable lineage:

```
genesis → 4534022d (G2) → 4574ec16 (G3) → 671d37db (G4) → 748d6956 (G-OPS)
        → 0866cda9 (G-NAV) → 7b979aee (G6) → c42a598b (G7)
        → 7eb0ba28 (GATE-LL-9) → 3db01031 (GATE-LL-8) → 98a5d897 (GATE-LL-SEAL)
```

(GATE-LL-0 (32 receipts), GATE-LL-1, GATE-LL-SPIKE carry their own genesis-rooted
sub-chains; GATE-LL-RECEPTION branches off G3. Whole forest: 44 receipts, verifies clean.)

- **Cross-family verdict:** `VERDICT: PASS / 95 / SEAL-OK` — headless `pi 0.80.3
  --provider openai-codex` (GPT family), RE-JUDGE#8, single-turn `--no-tools`, natural
  completion after seven 0-byte attempts; artifact `state/loomlattice/sho-p8-r8-verdict-gpt.md`
  (sha256 `94602c13…`), imported fd-pinned byte-identical. Trajectory r1 FAIL/41 → r2 FAIL/46
  → r3 FAIL/32 → r4 FAIL/68 → r8 PASS/95.
- **`just security-gate` PASS rc=0** — every sub-check, including the b.4 lineage pin
  confirmed against the real G7 `c42a598b`.
- **`just seal` PASS** — all 14 `[mvp].hermetic_gates` re-proved inside a fresh working-tree
  copy (incl. the full `just gate-stack`), whole-forest fable verify (d), the copy's own
  security-gate (e), `at_seal_test_count=6975` derived from this run's own
  `cargo test --workspace --lib` (f), then the mint + post-mint whole-forest re-verify.
- **Honesty fields carried in the receipt:** `fresh_clone=false`,
  `mechanism=working-tree-copy (HEAD-pinned 8e438f5, uncommitted P5–P8)`, `base_head`,
  `tree_digest=sha256-copy-manifest:50d67543…`. Re-cut as a true fresh clone once Luke pushes.
- **Live lane (`[mvp].live_requirements`) remains OPEN and Luke-attended:** 30-min soak +
  burn-in, GATE-LL-1 live bring-up, GATE-LL-7 operability eval, remote thin-client smoke,
  RECEPTION live breadth — all disclosed, none fabricated.
