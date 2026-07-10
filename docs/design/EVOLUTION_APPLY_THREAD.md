# DESIGN: EVOLUTION_APPLY_THREAD — P8-6 apply-glue (as-built) · 2026-07-09

> **UNARMED.** `factory.authorize.loomlattice-evolution` is read-never-write
> and, per `ll-evolution`'s own crate docs, structurally **cannot** be
> observed as armed by this build phase (`try_arm` can never return `Ok` —
> its `Ok` type is `Infallible`). This design adds a typed thread from a
> judged proposal to the terminal `ApplyRequest` bundle; it does not arm, and
> it cannot actuate anything. Fiber: F3, `crates/ll-evolution/src/**` only.

## Scope

`ll-evolution`'s pre-existing T0.8 stub (`GATE-LL-10-STUB`) already gives the
crate: `Proposal`/`Evaluation`/`RollbackPlan` types, a judge-outside-the-loop
scaffold (`EvolutionLoop::submit_for_judgement`, self-grading refused), a
Goodhart guard (`GraderSpec`/`GoodhartGuard`, fingerprint-tampering detected),
and a structurally-unreachable `attempt_apply` (`Result<Infallible,
ArmingRefusal>`). What was missing was the *next* link: turning a judged,
`Accept`-verdict `Evaluation` into the exact three-identifier shape
`ll_comms::consent::audit::admit` reads — **without** ever depending on
`ll-comms` (whose `EvolutionApplyBundle`/`ReceiptRow` types are deliberately
`pub(crate)`, P4 HIGH-B-sealed, and cannot even be named from outside that
crate).

This build phase adds `crates/ll-evolution/src/apply_thread.rs`:
`EvolutionLedger` (the ONE `ll_core::ReceiptChain` writer for this thread),
`EvolutionReceiptId` (a ledger-resolved receipt id newtype), `HumanApprover`
(a validated identity newtype), `ApplyRequest` (the terminal bundle), and the
single public entry point `mint_apply_request`. The pre-existing
`GoodhartGuard`/`GraderSpec` code is **byte-unchanged** — law 27 (Goodhart
guard fingerprint stability) holds trivially because this build phase never
touches that code at all; it only builds on top of `EvolutionLoop`'s already-
guarded `submit_for_judgement`/`evaluation_for` surface.

## The thread (mermaid)

```mermaid
flowchart TD
    A[Proposal::draft] -->|EvolutionLoop::propose| B(Drafted)
    B -->|submit_for_judgement<br/>self-grade refused, Goodhart-guarded| C{Judge outside the loop}
    C -->|Reject / Inconclusive| D[Evaluated, verdict != Accept]
    C -->|Accept| E[Evaluated, verdict == Accept]
    D -->|mint_apply_request| F[ApplyThreadError::VerdictNotAccept<br/>Blocked receipt minted]
    B -->|mint_apply_request, still Drafted/Submitted| G[ApplyThreadError::NotEvaluated<br/>Blocked receipt minted]
    E -->|mint_apply_request:<br/>approver blank?| H[ApplyThreadError::BlankHumanApprover<br/>Blocked receipt minted]
    E -->|mint_apply_request:<br/>approver named| I[EvolutionLedger::mint Pass receipt]
    I --> J[EvolutionLedger::resolve_receipt<br/>ids-only, ledger-sealed]
    J --> K["ApplyRequest{ proposal_id, evolution_receipt_id, human_approver }"]
    K -.->|"NO PATH IN THIS CRATE<br/>(no ll-comms dependency edge)"| L(("ll_comms::consent::audit::admit<br/>FUTURE, ARMED, Luke @ 0.A"))

    style L stroke-dasharray: 5 5
    style K fill:#eef,stroke:#33f
```

The dashed edge from `ApplyRequest` to `admit` is the honest boundary: it
does not exist as compiled code anywhere in this crate. It is drawn only to
show where a *future*, armed, `ll-comms`-aware caller would plug in.

## What `mint_apply_request` checks, in order

1. **Proposal exists** in the `EvolutionLoop` handed to it — else
   `UnknownProposal`.
2. **State is `Evaluated`** — else `NotEvaluated { state }`. This one check
   covers four distinct illegal states: `Drafted`/`Submitted` (never yet
   judged) and `Rejected`/`RolledBack` (already resolved, and — critically —
   this catches a proposal whose *stale* `Evaluation` record still says
   `Accept` after a later `reject()`/`mark_rolled_back()` call moved its
   state away from `Evaluated`; see
   `refuses_a_rolled_back_proposal_even_if_its_stale_evaluation_was_accept`).
3. **`EvolutionLoop::evaluation_for` returns `Some`** — else
   `NoEvaluationRecorded` (an internal-consistency guard; should be
   unreachable through the loop's own public API, but `Proposal`'s fields
   are public, so a test drives the defensive branch directly by hand-setting
   `state = Evaluated` without ever calling `submit_for_judgement`).
4. **The recorded verdict is `Accept`** — else `VerdictNotAccept { verdict }`.
5. **`human_approver` is non-blank** (`HumanApprover::new`) — else
   `BlankHumanApprover`.
6. Only then: mint a `Pass`-verdict receipt through `EvolutionLedger`,
   resolve its own just-sealed id via `EvolutionLedger::resolve_receipt`
   (never a bare unchecked string), and return the `ApplyRequest`.

Every branch except step 6's own mint failure (a malformed `ts` — an
unreceiptable event, since minting is what would produce the receipt to
receipt it with) mints exactly one `Blocked`-verdict refusal receipt before
returning its typed error. This mirrors `ll_router::advisory::AdvisoryAfferent
::advise`'s own "fails closed, never partially appends" law for its clock
failure mode.

## The "ids-only" law, applied one hop earlier

`ll_comms::consent::audit::admit` never trusts a caller-constructed receipt
row: it resolves a bare `evolution_receipt_id: Option<&str>` against *its
own* authoritative `BlackboardStore::get_receipt`. `ll-evolution` has no
`BlackboardStore` — it has no `ll-comms` dependency edge at all (see
`crates/ll-evolution/Cargo.toml`; this build phase's lease forbids adding
one) — so it cannot participate in *that* resolution. What it does instead is
apply the identical discipline one hop earlier, against the only
authoritative store it does own: `EvolutionReceiptId` can **only** be minted
by `EvolutionLedger::resolve_receipt`, which requires the named id to already
be sealed in *this crate's own* `EvolutionLedger` (a dedicated
`ll_core::ReceiptChain`). A `mint_apply_request` caller cannot construct an
`ApplyRequest` naming a receipt id nobody sealed, any more than an `admit`
caller can construct a `Decision::EvolutionApply` naming a receipt nobody
sealed into the blackboard.

**`EvolutionLedger`'s chain and `ll-comms`'s `BlackboardStore::receipts` chain
are two distinct chains.** This design does not claim otherwise. A future,
armed build phase's daemon-edge glue (not built here, not this fiber's job)
would need to separately re-mint the actual `evolution_apply`-classed,
`pass`-verdict receipt inside the `BlackboardStore`'s own chain — most
plausibly by copying `ApplyRequest`'s evidence trail across — before ever
calling `admit`. `mint_apply_request`'s receipt establishes that *this
crate's own judge-outside-the-loop process* reached an honest `Accept`; it is
not itself the `evolution_apply`-classed receipt `admit` will eventually
require.

## What `admit` consumes (read-only; `ll-comms` untouched)

```rust
// crates/ll-comms/src/consent/audit.rs (READ ONLY — P4-sealed, never edited)
pub fn admit(
    store: &BlackboardStore,
    minter: &DecisionIdMinter,
    intent: &CommandIntent,
    arming_lease_id: Option<&str>,
    evolution_receipt_id: Option<&str>,
    human_approver: Option<&str>,
) -> (Decision, ConsentAuditRow);
```

`ApplyRequest` is shaped to hand off exactly the last two parameters as bare
strings — `request.evolution_receipt_id().as_str()` and
`request.human_approver()` — the only two fields `admit` needs from this
crate's side of the boundary. `admit` itself resolves `evolution_receipt_id`
against `store.get_receipt`, builds a `pub(crate)` `EvolutionApplyBundle` via
`EvolutionApplyBundle::from_receipt_row` (requiring
`PermissionClass::EvolutionApply` + `verdict == "pass"` on that STORE-side
receipt), and only then can `decide` ever produce `Decision::EvolutionApply`.
Nothing in `ll-evolution` can construct, name, or bypass any of that —
`EvolutionApplyBundle`, `ReceiptRow`, `BlackboardStore`, and `admit` itself
are all unreachable from this crate (no dependency edge).

## Why armed-apply stays structurally absent

Three independent reasons, none of which changes with this build phase:

1. **Type-level:** `EvolutionLoop::attempt_apply` (T0.8, untouched) returns
   `Result<Infallible, ArmingRefusal>`. `Infallible` is uninhabited — no
   value of that type can exist, so no code path in this crate can ever
   observe an `Ok` from it, regardless of what evidence is presented.
2. **Crate-graph:** `ll-evolution`'s `Cargo.toml` carries no `ll-comms`
   dependency edge. `ApplyRequest` is complete, useful, inert data — but
   there is no compiled path from it to `ll_comms::consent::audit::admit`,
   because that crate does not exist in `ll-evolution`'s own extern prelude.
   A `compile_fail` doctest in `apply_thread.rs` proves this directly: `use
   ll_comms::consent::admit;` fails to compile *from this crate's own
   doctests*, which link against exactly this crate's own `Cargo.toml`.
3. **Behavioral (property-tested):** the proptest
   `mint_apply_request_property_ok_iff_accept_untouched_named_approver` fuzzes
   every combination of judged verdict (`Accept`/`Reject`/`Inconclusive`/
   none), post-evaluation state mutation (`Untouched`/`Rejected`/
   `RolledBack`), and approver shape (blank/whitespace/named), and proves
   `mint_apply_request` returns `Ok` in exactly the one combination that
   should succeed — every other combination refuses, receipted.

## The armed-beat plan for `GATE-LL-10` (post-MVP, NOT built here)

When Luke @ 0.A arms `factory.authorize.loomlattice-evolution` and a later
build phase is commissioned to wire it:

1. A new daemon-edge module (living in `ll-daemon` or a future `ll-comms`
   consumer, **not** `ll-evolution`, to preserve the crate-graph proof above)
   takes an `apply_thread::ApplyRequest`.
2. It re-mints the equivalent evidence as a `PermissionClass::EvolutionApply`,
   `Verdict::Pass` receipt inside the `BlackboardStore`'s own `receipts`
   chain (via whatever writer `ll-comms` exposes for that purpose at that
   time — never a second ad hoc format).
3. It calls `ll_comms::consent::audit::admit` with that store, a real
   `arming_lease_id` (itself resolved from a live, armed
   `ClaimsLeaseRow` — a separate arming step outside this thread's scope),
   the freshly-sealed store-side receipt id as `evolution_receipt_id`, and
   `request.human_approver()` as `human_approver`.
4. Only if `admit` returns `Decision::EvolutionApply` does anything resembling
   "apply" happen — and even then, `SendPermit` (`ll-comms`, P4-sealed)
   remains the sole actuation gate for anything that leaves this process.

None of steps 1–4 exist in this crate. This section documents the seam a
future phase would need, not code that ships now.

## Arming procedure (unchanged, restated for this thread)

`factory.authorize.loomlattice-evolution` is **read-never-write**, sole write
authority Luke @ 0.A, per `specs/GATES_RECEIPTS_ROADMAP.md` hard stop 6. No
code this fiber wrote reads, writes, or references that key except as an
inert string constant (`crate::ARMING_KEY`, pre-existing, untouched). Arming
this thread's downstream (`GATE-LL-10` live) is a distinct, future,
Luke-authorized build phase — never a side effect of building or testing
`apply_thread`.

## Verification

- `cargo test -p ll-evolution` — every existing T0.8 test plus this phase's
  new tests, including `goodhart_guard_*` (byte-unchanged, still passing) and
  the `apply_thread::tests::*` unit + property tests.
- `docs/design/DESIGN_P7.md`'s style/format is this document's template
  (as-built map, honest residuals, no fabricated "GREEN" claims beyond the
  scoped gate this fiber ran).

## Honest residuals (not seal-blocking — this fiber's own scope only)

- The armed-beat plan above is a design sketch, not code — a later, separate,
  arming-gated build phase's job.
- `EvolutionLedger`'s chain is a fresh, in-memory `ll_core::ReceiptChain` per
  caller-owned instance (mirrors `ll_router::advisory::AdvisoryAfferent`'s
  own internally-owned chain) — no persistence/wiring into
  `gates/receipts/**` is claimed or implied by this build phase.
