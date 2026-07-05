//! `lattice` — the `LoomLattice` Habitat front door binary.
//!
//! P0 scaffold: only `lattice bay validate` is wired (T0.5, F6 fiber ownership,
//! `DESIGN_P0.md` §4). The rest of the CLI surface (sessions, panes, looms, ...;
//! `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §8) lands P1-P2 per
//! `crates/ll-cli/PHASE-LANDS.md`.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ll_cli::bay;

/// The `lattice` command-line front door.
#[derive(Debug, Parser)]
#[command(name = "lattice", version, about = "LoomLattice Habitat front door (P0 scaffold: bay validation only)")]
struct Cli {
    /// The noun-verb command to run.
    #[command(subcommand)]
    command: TopCommand,
}

/// Top-level noun groups. P0 wires only `bay`; the remaining nouns from the CLI reference
/// (`session`, `pane`, `loom`, `service`, ...) land as the corresponding phases build them.
#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Bay manifest operations.
    Bay {
        /// The `bay` verb to run.
        #[command(subcommand)]
        action: BayAction,
    },
}

/// `lattice bay <action>`.
#[derive(Debug, Subcommand)]
enum BayAction {
    /// Validate bay manifest(s) against the bay-manifest schema and cross-field invariants.
    Validate {
        /// Validate every `<dir>/*.toml` file instead of a single manifest.
        #[arg(long)]
        all: bool,
        /// Root directory to scan when `--all` is set.
        #[arg(long, default_value = "bays")]
        dir: PathBuf,
        /// A single bay manifest file to validate (used when `--all` is not set).
        file: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        TopCommand::Bay {
            action: BayAction::Validate { all, dir, file },
        } => run_bay_validate(all, &dir, file.as_deref()),
    }
}

/// Runs `lattice bay validate`, printing a human-first report to stdout/stderr and returning
/// the process exit code (`0` = every scanned manifest valid, `1` = at least one rejected,
/// `2` = a usage or I/O error prevented validation from running at all).
fn run_bay_validate(all: bool, dir: &Path, file: Option<&Path>) -> ExitCode {
    if all {
        return run_bay_validate_all(dir);
    }
    if let Some(path) = file {
        run_bay_validate_one(path)
    } else {
        eprintln!("lattice bay validate: pass --all, or a single manifest path");
        ExitCode::from(2)
    }
}

/// Implements `lattice bay validate --all [--dir DIR]`.
fn run_bay_validate_all(dir: &Path) -> ExitCode {
    let report = match bay::validate_dir(dir) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("lattice bay validate --all: {err}");
            return ExitCode::from(2);
        }
    };

    for file_report in &report.reports {
        match &file_report.outcome {
            Ok(manifest) => println!("OK    {} ({})", file_report.path.display(), manifest.id),
            Err(err) => {
                println!("FAIL  {}", file_report.path.display());
                for line in err.to_string().lines() {
                    println!("        {line}");
                }
            }
        }
    }

    let duplicate_ids = report.duplicate_ids();
    for dup in &duplicate_ids {
        println!("FAIL  duplicate bay id across manifests: `{dup}`");
    }

    println!("{}/{} bay manifests valid", report.valid_count(), report.total());

    if report.all_valid() && duplicate_ids.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Implements `lattice bay validate <FILE>`.
fn run_bay_validate_one(path: &Path) -> ExitCode {
    match bay::validate_bay_file(path) {
        Ok(manifest) => {
            println!("OK    {} ({})", path.display(), manifest.id);
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("FAIL  {}", path.display());
            for line in err.to_string().lines() {
                println!("        {line}");
            }
            ExitCode::FAILURE
        }
    }
}
