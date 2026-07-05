# PHASE-LANDS — `ll-evolution`

**T0.8 stub content LANDED (F9 fiber, this commit): proposal/eval/rollback
TYPES (`Proposal`/`ProposalPayload`/`ProposalState`/`MutationTarget`), a
judge-outside-the-loop scaffold (`Judge` trait + `JudgeIdentity` + `Evaluation`
+ self-grading refusal in `EvolutionLoop::submit_for_judgement`), and a
Goodhart guard (`GoodhartGuard`/`GraderSpec`/`GraderFingerprint`) that reds on
seeded grader tamper (name, any dimension weight, or either threshold — see
`goodhart_guard_detects_seeded_*` tests). Apply is **structurally absent**:
`EvolutionLoop::attempt_apply` / `try_arm` return `Result<Infallible, ArmingRefusal>`
— no value of the `Ok` type can exist in this build. 80 meaningful tests,
`#![forbid(unsafe_code)]`, zero external dependencies. Mints the in-memory
`GATE-LL-10-STUB` receipt fixture (`mint_gate_ll_10_stub_receipt`) — this
crate never writes to `gates/receipts/**` itself.**

**Full `GATE-LL-10` EVOLUTION (live proposal execution: real apply, real
rollback execution, real arming verification against `factory.authorize.
loomlattice-evolution`) stays P10, post-MVP, ARMED-ONLY — sole write
authority Luke @ 0.A (roadmap hard stop 6). That build phase is not this
commit's scope; this file stays in place until it lands.**

Pre-declared workspace member (member-manifest.toml scaffold-vs-build
semantics, the GAP-1 cure): scaffolded at P0/T0.1 so the GATE-LL-0
byte-exact member census holds from genesis on; `build_phase` in the
manifest remains **P10 (roadmap; post-MVP, armed)** — only the T-evo stub
(this file's content) lands at P0/T0.8, exactly as the manifest documents.

This crate stays `#![forbid(unsafe_code)]` + workspace-lint-clean (check +
clippy `-D warnings` + `-W clippy::pedantic`, all zero-warning). The
>=50-meaningful-tests rule is satisfied by the T0.8 stub's 80 tests.
