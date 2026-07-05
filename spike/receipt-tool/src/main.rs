//! `ll-spike-receipt` CLI — the host-side helper the T0.7 spike plugin and
//! `scripts/spike-capabilities.sh` invoke to mint, hash-chain, and validate
//! `GATE-LL-SPIKE` capability receipts.
//!
//! Subcommands:
//!
//! - `mint`: build one receipt (as JSON) from flags.
//! - `chain`: read N receipt JSON files, hash-chain them in argument order,
//!   print the resulting JSON array.
//! - `validate`: read a JSON array of receipts (file or `-` for stdin) and
//!   run the full [`ll_spike_receipt::validate_chain`] +
//!   [`ll_spike_receipt::summarize_chain`] checks.
//! - `selftest`: an in-process functional smoke test of the mint/chain/
//!   validate round trip (no filesystem, no zellij) — this is what
//!   `scripts/spike-capabilities.sh --selftest` calls in addition to
//!   `cargo test`, so the bash harness has a real behavioural check it can
//!   run without the Rust toolchain's own test runner.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use ll_spike_receipt::{
    chain_receipts, summarize_chain, validate_chain, Capability, Evidence, GateVerdict,
    PermissionClass, SpikeReceipt, Verdict,
};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("ll-spike-receipt: error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Dispatches to the requested subcommand.
///
/// # Errors
///
/// Returns a human-readable message on unknown subcommands, missing/invalid
/// flags, or I/O and (de)serialization failures.
fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first() else {
        print_usage();
        return Ok(ExitCode::FAILURE);
    };
    match cmd.as_str() {
        "mint" => cmd_mint(&args[1..]),
        "chain" => cmd_chain(&args[1..]),
        "validate" => cmd_validate(&args[1..]),
        "selftest" => Ok(cmd_selftest()),
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown subcommand `{other}` (try `help`)")),
    }
}

fn print_usage() {
    println!(
        "ll-spike-receipt <mint|chain|validate|selftest|help>\n\n\
         mint --capability <a-mouse|b-focus-tab-switch|c-daemon-channel|d-tab-bar-badge> \\\n\
         \x20\x20\x20\x20--verdict <pass|fail|partial|skipped|blocked> --id <ID> --ts <RFC3339> \\\n\
         \x20\x20\x20\x20--actor <ACTOR> --action <ACTION> --permission-class <read|local_write|process_control> \\\n\
         \x20\x20\x20\x20--evidence-kind <KIND> --evidence-value <VALUE> \\\n\
         \x20\x20\x20\x20[--downgrade-reason <REASON> --keyboard-fallback <FALLBACK>]\n\
         chain <receipt.json> <receipt.json> ...   (prints hash-chained JSON array)\n\
         validate <chain.json|->                    (exit 0 = gate passes)\n\
         selftest                                    (in-process smoke test)"
    );
}

/// Finds the value following a `--name` flag in `args`.
fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn parse_capability(args: &[String]) -> Result<Capability, String> {
    let raw = flag(args, "--capability").ok_or("missing --capability")?;
    Capability::from_id(raw).map_err(|e| e.to_string())
}

fn parse_verdict(args: &[String]) -> Result<Verdict, String> {
    let raw = flag(args, "--verdict").ok_or("missing --verdict")?;
    match raw {
        "pass" => Ok(Verdict::Pass),
        "fail" => Ok(Verdict::Fail),
        "partial" => Ok(Verdict::Partial),
        "skipped" => Ok(Verdict::Skipped),
        "blocked" => Ok(Verdict::Blocked),
        other => Err(format!("unknown --verdict `{other}`")),
    }
}

fn parse_permission_class(args: &[String]) -> Result<PermissionClass, String> {
    let raw = flag(args, "--permission-class").ok_or("missing --permission-class")?;
    match raw {
        "read" => Ok(PermissionClass::Read),
        "local_write" => Ok(PermissionClass::LocalWrite),
        "process_control" => Ok(PermissionClass::ProcessControl),
        "external_write" => Ok(PermissionClass::ExternalWrite),
        "armed" => Ok(PermissionClass::Armed),
        "evolution_apply" => Ok(PermissionClass::EvolutionApply),
        other => Err(format!("unknown --permission-class `{other}`")),
    }
}

fn cmd_mint(args: &[String]) -> Result<ExitCode, String> {
    let capability = parse_capability(args)?;
    let verdict = parse_verdict(args)?;
    let permission_class = parse_permission_class(args)?;
    let id = flag(args, "--id").ok_or("missing --id")?;
    let ts = flag(args, "--ts").ok_or("missing --ts")?;
    let actor = flag(args, "--actor").ok_or("missing --actor")?;
    let action = flag(args, "--action").ok_or("missing --action")?;
    let evidence_kind = flag(args, "--evidence-kind").unwrap_or("log");
    let evidence_value = flag(args, "--evidence-value").unwrap_or("");
    let evidence = vec![Evidence::new(evidence_kind, evidence_value)];

    let downgrade_reason = flag(args, "--downgrade-reason");
    let keyboard_fallback = flag(args, "--keyboard-fallback");

    let receipt = match (downgrade_reason, keyboard_fallback) {
        (Some(reason), Some(fallback)) => SpikeReceipt::downgrade(
            id,
            ts,
            actor,
            action,
            permission_class,
            capability,
            verdict,
            evidence,
            reason,
            fallback,
        ),
        (None, None) => {
            if !verdict.is_pass() {
                return Err(format!(
                    "verdict {verdict:?} requires --downgrade-reason and --keyboard-fallback"
                ));
            }
            SpikeReceipt::pass(id, ts, actor, action, permission_class, capability, evidence)
        }
        _ => return Err("--downgrade-reason and --keyboard-fallback must be given together".to_string()),
    };

    let json = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(ExitCode::SUCCESS)
}

fn read_receipts_from_paths(paths: &[String]) -> Result<Vec<SpikeReceipt>, String> {
    let mut receipts = Vec::with_capacity(paths.len());
    for path in paths {
        let text = fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
        let receipt: SpikeReceipt =
            serde_json::from_str(&text).map_err(|e| format!("parsing {path}: {e}"))?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

fn cmd_chain(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() {
        return Err("chain requires at least one receipt JSON file path".to_string());
    }
    let mut receipts = read_receipts_from_paths(args)?;
    chain_receipts(&mut receipts).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&receipts).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(ExitCode::SUCCESS)
}

fn read_chain_input(source: &str) -> Result<String, String> {
    if source == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read_to_string(source).map_err(|e| format!("reading {source}: {e}"))
    }
}

fn cmd_validate(args: &[String]) -> Result<ExitCode, String> {
    let source = args.first().map_or("-", String::as_str);
    let text = read_chain_input(source)?;
    let receipts: Vec<SpikeReceipt> =
        serde_json::from_str(&text).map_err(|e| format!("parsing chain: {e}"))?;

    match validate_chain(&receipts) {
        Ok(()) => {
            let verdict = summarize_chain(&receipts).map_err(|e| e.to_string())?;
            match verdict {
                GateVerdict::AllPass => println!("GATE-LL-SPIKE: PASS (4/4 capabilities, 0 downgrades)"),
                GateVerdict::PassWithDowngrades(n) => {
                    println!("GATE-LL-SPIKE: PASS-DOWNGRADED ({n} of 4 capabilities used an authorized keyboard-only downgrade)");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("GATE-LL-SPIKE: FAIL — {e}");
            Ok(ExitCode::FAILURE)
        }
    }
}

fn cmd_selftest() -> ExitCode {
    let mut failures: Vec<&str> = Vec::new();

    // Check 1: a well-formed all-pass chain validates and summarizes clean.
    {
        let mut chain = vec![
            SpikeReceipt::pass(
                "st-a",
                "2026-07-06T00:00:00Z",
                "selftest",
                "probe",
                PermissionClass::Read,
                Capability::AMouse,
                vec![Evidence::new("log", "ok")],
            ),
            SpikeReceipt::pass(
                "st-b",
                "2026-07-06T00:00:00Z",
                "selftest",
                "probe",
                PermissionClass::LocalWrite,
                Capability::BFocusTabSwitch,
                vec![Evidence::new("log", "ok")],
            ),
            SpikeReceipt::pass(
                "st-c",
                "2026-07-06T00:00:00Z",
                "selftest",
                "probe",
                PermissionClass::ProcessControl,
                Capability::CDaemonChannel,
                vec![Evidence::new("log", "ok")],
            ),
            SpikeReceipt::pass(
                "st-d",
                "2026-07-06T00:00:00Z",
                "selftest",
                "probe",
                PermissionClass::LocalWrite,
                Capability::DTabBarBadge,
                vec![Evidence::new("log", "ok")],
            ),
        ];
        if chain_receipts(&mut chain).is_err() {
            failures.push("check1: chain_receipts failed unexpectedly");
        } else if !matches!(summarize_chain(&chain), Ok(GateVerdict::AllPass)) {
            failures.push("check1: expected AllPass summary");
        }
    }

    // Check 2: tampering with an evidence entry after chaining must be caught.
    {
        let mut chain = selftest_fixture_chain();
        let _ = chain_receipts(&mut chain);
        chain[1].evidence.push(Evidence::new("tamper", "x"));
        if validate_chain(&chain).is_ok() {
            failures.push("check2: tamper was NOT detected");
        }
    }

    // Check 3: an unauthorized failure (no downgrade) must fail the gate.
    {
        let mut chain = selftest_fixture_chain();
        chain[2].verdict = Verdict::Fail;
        chain[2].spike.downgrade_authorized = false;
        let _ = chain_receipts(&mut chain);
        if validate_chain(&chain).is_ok() {
            failures.push("check3: unauthorized failure was NOT rejected");
        }
    }

    // Check 4: an authorized downgrade must still pass the gate.
    {
        let mut chain = selftest_fixture_chain();
        chain[0] = SpikeReceipt::downgrade(
            "st-a-downgrade",
            "2026-07-06T00:00:00Z",
            "selftest",
            "probe",
            PermissionClass::Read,
            Capability::AMouse,
            Verdict::Blocked,
            vec![Evidence::new("log", "blocked")],
            "terminal cannot report mouse events",
            "arrow-key navigation",
        );
        let _ = chain_receipts(&mut chain);
        if !matches!(validate_chain(&chain), Ok(())) {
            failures.push("check4: authorized downgrade did NOT pass");
        }
    }

    if failures.is_empty() {
        println!("selftest: PASS (4/4 internal checks)");
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("selftest: FAIL — {f}");
        }
        ExitCode::FAILURE
    }
}

fn selftest_fixture_chain() -> Vec<SpikeReceipt> {
    vec![
        SpikeReceipt::pass(
            "fx-a",
            "2026-07-06T00:00:00Z",
            "selftest",
            "probe",
            PermissionClass::Read,
            Capability::AMouse,
            vec![Evidence::new("log", "ok")],
        ),
        SpikeReceipt::pass(
            "fx-b",
            "2026-07-06T00:00:00Z",
            "selftest",
            "probe",
            PermissionClass::LocalWrite,
            Capability::BFocusTabSwitch,
            vec![Evidence::new("log", "ok")],
        ),
        SpikeReceipt::pass(
            "fx-c",
            "2026-07-06T00:00:00Z",
            "selftest",
            "probe",
            PermissionClass::ProcessControl,
            Capability::CDaemonChannel,
            vec![Evidence::new("log", "ok")],
        ),
        SpikeReceipt::pass(
            "fx-d",
            "2026-07-06T00:00:00Z",
            "selftest",
            "probe",
            PermissionClass::LocalWrite,
            Capability::DTabBarBadge,
            vec![Evidence::new("log", "ok")],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::{
        cmd_selftest, flag, parse_capability, parse_permission_class, parse_verdict, run,
    };
    use ll_spike_receipt::Capability;
    use std::process::ExitCode;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn flag_finds_value_after_name() {
        let a = args(&["--capability", "a-mouse"]);
        assert_eq!(flag(&a, "--capability"), Some("a-mouse"));
    }

    #[test]
    fn flag_returns_none_when_absent() {
        let a = args(&["--other", "x"]);
        assert_eq!(flag(&a, "--capability"), None);
    }

    #[test]
    fn flag_returns_none_when_value_missing() {
        let a = args(&["--capability"]);
        assert_eq!(flag(&a, "--capability"), None);
    }

    #[test]
    fn parse_capability_accepts_all_four_ids() {
        for (raw, expected) in [
            ("a-mouse", Capability::AMouse),
            ("b-focus-tab-switch", Capability::BFocusTabSwitch),
            ("c-daemon-channel", Capability::CDaemonChannel),
            ("d-tab-bar-badge", Capability::DTabBarBadge),
        ] {
            let a = args(&["--capability", raw]);
            assert_eq!(parse_capability(&a), Ok(expected));
        }
    }

    #[test]
    fn parse_capability_rejects_unknown() {
        let a = args(&["--capability", "z-unknown"]);
        assert!(parse_capability(&a).is_err());
    }

    #[test]
    fn parse_capability_missing_flag_errors() {
        let a: Vec<String> = Vec::new();
        assert_eq!(parse_capability(&a), Err("missing --capability".to_string()));
    }

    #[test]
    fn parse_verdict_accepts_all_five() {
        for raw in ["pass", "fail", "partial", "skipped", "blocked"] {
            let a = args(&["--verdict", raw]);
            assert!(parse_verdict(&a).is_ok());
        }
    }

    #[test]
    fn parse_verdict_rejects_unknown() {
        let a = args(&["--verdict", "maybe"]);
        assert!(parse_verdict(&a).is_err());
    }

    #[test]
    fn parse_permission_class_accepts_all_six() {
        for raw in [
            "read",
            "local_write",
            "process_control",
            "external_write",
            "armed",
            "evolution_apply",
        ] {
            let a = args(&["--permission-class", raw]);
            assert!(parse_permission_class(&a).is_ok());
        }
    }

    #[test]
    fn parse_permission_class_rejects_unknown() {
        let a = args(&["--permission-class", "sudo"]);
        assert!(parse_permission_class(&a).is_err());
    }

    #[test]
    fn run_help_prints_usage_and_succeeds() {
        let a = args(&["help"]);
        assert!(matches!(run(&a), Ok(ExitCode::SUCCESS)));
    }

    #[test]
    fn run_unknown_subcommand_errors() {
        let a = args(&["frobnicate"]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn run_no_args_returns_failure_exit_code() {
        let a: Vec<String> = Vec::new();
        assert!(matches!(run(&a), Ok(ExitCode::FAILURE)));
    }

    #[test]
    fn mint_missing_required_flag_errors() {
        let a = args(&["mint", "--capability", "a-mouse"]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn mint_downgrade_requires_both_fields_together() {
        let a = args(&[
            "mint",
            "--capability",
            "a-mouse",
            "--verdict",
            "blocked",
            "--id",
            "x",
            "--ts",
            "2026-07-06T00:00:00Z",
            "--actor",
            "t",
            "--action",
            "probe",
            "--permission-class",
            "read",
            "--downgrade-reason",
            "reason only",
        ]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn mint_pass_with_non_pass_verdict_errors() {
        let a = args(&[
            "mint",
            "--capability",
            "a-mouse",
            "--verdict",
            "fail",
            "--id",
            "x",
            "--ts",
            "2026-07-06T00:00:00Z",
            "--actor",
            "t",
            "--action",
            "probe",
            "--permission-class",
            "read",
        ]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn mint_valid_pass_succeeds() {
        let a = args(&[
            "mint",
            "--capability",
            "a-mouse",
            "--verdict",
            "pass",
            "--id",
            "x",
            "--ts",
            "2026-07-06T00:00:00Z",
            "--actor",
            "t",
            "--action",
            "probe",
            "--permission-class",
            "read",
            "--evidence-kind",
            "log",
            "--evidence-value",
            "ok",
        ]);
        assert!(matches!(run(&a), Ok(ExitCode::SUCCESS)));
    }

    #[test]
    fn selftest_reports_pass() {
        assert!(matches!(cmd_selftest(), ExitCode::SUCCESS));
    }

    #[test]
    fn chain_requires_at_least_one_path() {
        let a = args(&["chain"]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn chain_missing_file_errors() {
        let a = args(&["chain", "/nonexistent/path/receipt.json"]);
        assert!(run(&a).is_err());
    }

    #[test]
    fn validate_missing_stdin_like_garbage_errors() {
        // "-" reads stdin; feeding a bogus path instead exercises the file
        // branch's error path deterministically without touching stdin.
        let a = args(&["validate", "/nonexistent/chain.json"]);
        assert!(run(&a).is_err());
    }
}
