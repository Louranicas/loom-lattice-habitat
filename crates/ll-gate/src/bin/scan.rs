//! `ll-gate-scan` — the T0.6 anti-pattern scanner CLI. This binary is the
//! callable surface `just gate` wires in (the justfile recipe itself is
//! owned by the F3 fiber, per `DESIGN_P0.md`'s ownership map).
//!
//! Usage: `ll-gate-scan [PATH ...]` — scans each path (file or directory,
//! recursively), printing a report and exiting non-zero if any seeded
//! violation was found. With no arguments, scans the current directory.
#![forbid(unsafe_code)]

use ll_gate::{render_text, scan_paths};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

/// Execute the scanner for already-decoded CLI arguments.
///
/// Keeping the operational entrypoint separate from the process adapter makes the binary
/// callable surface independently visible to source-graph tooling (which globally deduplicates
/// generic `main` labels) while preserving the exact command-line behavior.
fn run_scan_cli(args: &[String]) -> ExitCode {
    let roots: Vec<PathBuf> = if args.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.iter().map(PathBuf::from).collect()
    };

    match scan_paths(&roots) {
        Ok(report) => {
            let rendered = render_text(&report);
            print!("{rendered}");
            if report.is_clean() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("ll-gate-scan: I/O error scanning tree: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run_scan_cli(&args)
}
