//! `ll-runbook` — a TOML runbook FSM parser + indexer + `GATE-RB-01..05`
//! sub-gates over the fixed 8-field runbook schema (`authority` ->
//! `boundary` -> `preconditions` -> `steps` -> `verification` -> `receipt`
//! -> `rollback` -> `abort`), plus the four seed runbooks this repo ships
//! at `runbooks/` (`stack-recover`, `glass-degraded`, `daemon-restart`,
//! `burn-in-swap`).
//!
//! LL-GENESIS-20260705 · P5 (T5.2, `../loom-lattice/P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md`
//! §3, `../loom-lattice/SPEC_p5-ops-resolutions_LL20260707.md` §5). Census:
//! this package is a canonical member of `gates/member-manifest.toml`
//! (`GATE-LL-0` byte-match law), pre-declared at P0/T0.1 per `DESIGN_P0.md`
//! (R-2 amendment) and landing for real at this phase.
//!
//! # Module map
//!
//! - [`schema`] — the validated [`schema::Runbook`] type tree (the FSM's
//!   eight states as Rust structs).
//! - [`findings`] — [`findings::MissingFieldFinding`], the indexer's typed
//!   output for an absent/blank required field.
//! - [`parse`] — [`parse::parse_runbook_toml`]: the two-stage parser
//!   (structural missing-field pass, then a fully validated
//!   [`schema::Runbook`]).
//! - [`indexer`] — [`indexer::index_dir`]: walks a directory of `*.toml`
//!   runbooks and aggregates every file's parse outcome.
//! - [`fsm`] — the `steps -> armed_pause -> steps` walk
//!   ([`fsm::walk_default`] plus an internal armed-evidence walk). Crossing
//!   an armed pause is not part of this crate's public API until a verified
//!   consent authority is wired to it.
//! - [`gate_rb`] — the five ratified `GATE-RB-01..05` sub-gate checks
//!   ([`gate_rb::evaluate_all`]/[`gate_rb::evaluate_static`]) and their
//!   [`gate_rb::GateReport`] result type.
//! - [`receipt`] — composes [`ll_core::ReceiptChain`]/[`ll_core::LatticeReceipt`]
//!   to mint a runbook run's own completion receipt and the five
//!   `GATE-RB` sub-receipts. Never a second receipt format (P5 law 1);
//!   never a second hash implementation (P5 law 2) — every hash is
//!   `ll-core`'s own, reached only through [`ll_core::ReceiptChain::append`].
//! - [`error`] — [`error::RunbookError`], the single error type.
//!
//! # Boundary
//!
//! `ll-runbook` never actuates anything: it parses, analyzes, and — via
//! [`receipt`] — mints in-memory receipt records. It has no dependency on
//! `ll-comms`' consent/dispatch machinery and never touches
//! `factory.authorize.*` itself; wiring a runbook's armed step to a real
//! `ll-comms::consent::admit`/`SendPermit` actuation path is T5.5/assembler
//! scope (P5 law 3), not this crate's.
#![forbid(unsafe_code)]

/// The single error type for every fallible operation in this crate.
pub mod error;
/// The runbook FSM's `steps -> armed_pause -> steps` walk and
/// Public callers can only use [`fsm::walk_default`], which always halts at
/// an armed step. The evidence-bearing continuation remains crate-private.
pub mod fsm;
/// One missing/blank required field found while parsing a runbook.
pub mod findings;
/// The five ratified `GATE-RB-01..05` sub-gate checks.
pub mod gate_rb;
/// Walks a directory of runbook TOML files, aggregating parse outcomes.
pub mod indexer;
/// The two-stage runbook TOML parser.
pub mod parse;
/// Composes `ll-core`'s `ReceiptChain`/`LatticeReceipt` for runbook and
/// gate receipts.
pub mod receipt;
/// The validated runbook type tree (the fixed 8-field schema).
pub mod schema;

pub use error::RunbookError;
pub use findings::MissingFieldFinding;
pub use fsm::{walk_default, ArmedHalt, FsmRun};
pub use gate_rb::{evaluate_all, evaluate_static, GateId, GateOutcome, GateReport, GateVerdict};
pub use indexer::{index_dir, IndexEntry, IndexReport};
pub use parse::{parse_runbook_toml, ParseOutcome};
pub use receipt::{build_run_receipt, mint_gate_receipts, mint_run_receipt};
pub use schema::{Abort, Authority, Boundary, Precondition, ReceiptSpec, Rollback, Runbook, Step, Verification};

#[cfg(test)]
mod lib_tests {
    use crate::{evaluate_static, parse_runbook_toml, walk_default, ParseOutcome};

    const MINIMAL_VALID: &str = r#"
        id = "lib-smoke"
        mutating = false

        [authority]
        who = "operator"
        role = "ops"

        [boundary]
        scope = "smoke test scope"

        [[preconditions]]
        id = "p1"
        description = "d"
        checked_by_step = "step-1"

        [[steps]]
        id = "step-1"
        description = "d"
        idempotent = true

        [[verification]]
        step_id = "step-1"
        description = "d"
        evidence = "e"

        [receipt]
        action = "runbook.lib-smoke.run"

        [rollback]
        description = "d"

        [abort]
        description = "d"
        safe_stop = true
    "#;

    #[test]
    fn public_api_parses_walks_and_gates_a_minimal_runbook() {
        let outcome = parse_runbook_toml("lib-smoke.toml", MINIMAL_VALID).expect("parses");
        assert!(matches!(outcome, ParseOutcome::Valid(_)));
        let runbook = outcome.as_runbook().expect("valid");
        let run = walk_default(runbook);
        assert!(run.is_complete());
        let report = evaluate_static(runbook);
        assert!(report.all_green(), "{:?}", report.outcomes());
    }

    #[test]
    fn public_re_exports_are_reachable_without_module_qualification() {
        use crate::{Abort, Authority, Boundary, GateId, Precondition, ReceiptSpec, Rollback, Runbook, Step, Verification};
        let runbook = Runbook {
            id: "x".to_string(),
            mutating: false,
            authority: Authority {
                who: "w".to_string(),
                role: "r".to_string(),
                arm_required: false,
                arming_key: None,
            },
            boundary: Boundary {
                scope: "s".to_string(),
                allowed_paths: Vec::new(),
            },
            preconditions: Vec::<Precondition>::new(),
            steps: Vec::<Step>::new(),
            verification: Vec::<Verification>::new(),
            receipt: ReceiptSpec {
                action: "a".to_string(),
                note: None,
            },
            rollback: Rollback {
                description: "d".to_string(),
                steps: Vec::new(),
            },
            abort: Abort {
                description: "d".to_string(),
                safe_stop: true,
            },
        };
        assert_eq!(runbook.id, "x");
        assert_eq!(GateId::Rb01.as_str(), "GATE-RB-01");
    }
}
