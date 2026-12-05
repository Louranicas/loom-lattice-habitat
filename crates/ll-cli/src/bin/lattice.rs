//! `lattice` — the `LoomLattice` Habitat front door binary.
//!
//! P0 scaffold: `lattice bay validate` (T0.5, F6 fiber, manifest-file
//! validation, untouched by this phase). P2 (T2.3): the Socket API v1 CLI
//! tree — `loom`/`pane`/`bay list|get`/`wait`/`dispatch`/`events` dispatch
//! over a `lattice.sock` connection (see [`ll_cli::client`]); global
//! `--json` prints an exact protocol mirror of the daemon's response (see
//! [`ll_cli::output`]). P3 (T3.5) adds `wait pane|output` (genuine
//! server-side, event-driven blocking waits — `ll_daemon::waits::WaitLedger`)
//! and `readback subscribe|dump`. `receipt`/`agent`/`skill`/`daemon` are
//! honest B4 stubs (see [`ll_cli::cmd`]'s module docs for the
//! collision-prevention contract). P5 (T5.5,
//! `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6) adds the
//! `just`/`runbook`/`fabric` ops-substrate nouns (local-file, never the
//! daemon socket) and `status` (Socket-API-backed `status.substrate`). P6
//! (`SPEC_p6-nav-and-profiles_LL20260708.md`) adds `profile`/`keymap`
//! (local-file) and `nav` (the first noun to link `ll-daemon` in
//! production). P7 (`SPEC_p6-p8-completion-and-seal_LL20260707.md` §2)
//! wires `model` (`list|show|route`), `memory` (`recall|remember`), `graph`
//! (`export|audit`) — all local-file, composing `ll-router`/`ll-memory`
//! directly — and `metabolize --re-audit [--dry-run]`, the CLI edge that
//! injects the real wall clock into `ll_loom::capsule_decay`'s judged
//! re-audit pass. P8 (T8.2, `SPEC_p6-p8-completion-and-seal_LL20260707.md`
//! §2, GATE-LL-8 "REMOTE") wires `snapshot` (`create|restore|verify` — see
//! `ll_cli::cmd::snapshot`) and `watch` (`start|stop|observe|approve` — see
//! `ll_cli::cmd::watch`), both composing `ll_daemon::persist` directly;
//! `watch` is structurally read-only (`approve` always refuses — see that
//! module's own docs). The remaining CLI surface (sessions,
//! layouts, services, ...; `../loom-lattice/
//! CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §8) lands in later phases
//! per `crates/ll-cli/PHASE-LANDS.md`.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ll_cli::bay;
use ll_cli::client::{default_socket_path, LatticeClient};
use ll_cli::cmd;

/// The `lattice` command-line front door.
#[derive(Debug, Parser)]
#[command(name = "lattice", version, about = "LoomLattice Habitat front door")]
struct Cli {
    /// Emit machine-readable output: for every Socket-API-backed noun
    /// (`loom`/`pane`/`bay list|get`/`wait`/`dispatch`/`events`), this is an
    /// EXACT mirror of the daemon's wire response (`ll_cli::output::render_json`)
    /// — never a reshaped or relabeled view. Ignored by `bay validate` (a
    /// P0, file-based verb with its own established report format) and by
    /// the `receipt`/`agent`/`skill`/`daemon` B4 stubs.
    #[arg(long, global = true)]
    json: bool,

    /// The noun-verb command to run.
    #[command(subcommand)]
    command: TopCommand,
}

/// Top-level noun groups. T2.3 wires `bay` (both its P0 manifest verbs and
/// its new Socket API verbs), `loom`, `pane`, `wait`, `dispatch`, `events`,
/// plus the frozen `receipt`/`agent`/`skill`/`daemon` B4 stub leaves. The
/// remaining nouns from the CLI reference land as later phases build them.
#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Bay manifest validation (P0) and Socket API bay operations (T2.3).
    Bay {
        /// The `bay` verb to run.
        #[command(subcommand)]
        action: BayAction,
    },
    /// Loom lifecycle operations (Socket API v1 `loom.*`).
    Loom {
        /// The `loom` verb to run.
        #[command(subcommand)]
        action: cmd::loom::LoomAction,
    },
    /// Pane rollup (Socket API v1 `pane.*`).
    Pane {
        /// The `pane` verb to run.
        #[command(subcommand)]
        action: cmd::pane::PaneAction,
    },
    /// Waits (Socket API v1 `wait.*`).
    Wait {
        /// The `wait` verb to run.
        #[command(subcommand)]
        action: cmd::wait::WaitAction,
    },
    /// Readback captures (Socket API v1 `readback.*`, T3.5).
    Readback {
        /// The `readback` verb to run.
        #[command(subcommand)]
        action: cmd::readback::ReadbackAction,
    },
    /// Dispatch queue (Socket API v1 `dispatch.*`).
    Dispatch {
        /// The `dispatch` verb to run.
        #[command(subcommand)]
        action: cmd::dispatch::DispatchAction,
    },
    /// Topic subscription (Socket API v1 `events.*`).
    Events {
        /// The `events` verb to run.
        #[command(subcommand)]
        action: cmd::events::EventsAction,
    },
    /// Receipts (B4 stub — see `ll_cli::cmd::receipt`).
    Receipt {
        /// The `receipt` verb to run.
        #[command(subcommand)]
        action: cmd::receipt::ReceiptAction,
    },
    /// Agent-actuator compat alias (B4 stub — see `ll_cli::cmd::agent`).
    Agent {
        /// The `agent` verb to run.
        #[command(subcommand)]
        action: cmd::agent::AgentAction,
    },
    /// In-band skill manual (B4 stub — see `ll_cli::cmd::skill`).
    Skill {
        /// The `skill` verb to run.
        #[command(subcommand)]
        action: cmd::skill::SkillAction,
    },
    /// Daemon process control (B4 stub — see `ll_cli::cmd::daemon`).
    Daemon {
        /// The `daemon` verb to run.
        #[command(subcommand)]
        action: cmd::daemon::DaemonAction,
    },
    /// Recipe discovery + classify-before-execute (P5/T5.5 — see
    /// `ll_cli::cmd::just`). Local-file, never the daemon socket.
    Just {
        /// The `just` verb to run.
        #[command(subcommand)]
        action: cmd::just::JustAction,
    },
    /// Runbook FSM index/show/validate/run (P5/T5.5 — see
    /// `ll_cli::cmd::runbook`). Local-file, never the daemon socket.
    Runbook {
        /// The `runbook` verb to run.
        #[command(subcommand)]
        action: cmd::runbook::RunbookAction,
    },
    /// Fabric pattern provenance (P5/T5.5 — see `ll_cli::cmd::fabric`).
    /// Local-file, never the daemon socket.
    Fabric {
        /// The `fabric` verb to run.
        #[command(subcommand)]
        action: cmd::fabric::FabricAction,
    },
    /// Substrate status aggregation (P5/T5.5, Socket API `status.substrate`
    /// — see `ll_cli::cmd::status`).
    Status,
    /// Keymap-pack resolution (P6/T6.1 — see `ll_cli::cmd::profile`).
    /// Local-file, never the daemon socket.
    Profile {
        /// The `profile` verb to run.
        #[command(subcommand)]
        action: cmd::profile::ProfileAction,
    },
    /// Keymap SSOT: pack conflicts / apply / revert (P6/T6.1 — see
    /// `ll_cli::cmd::keymap`). Local-file, never the daemon socket.
    Keymap {
        /// The `keymap` verb to run.
        #[command(subcommand)]
        action: cmd::keymap::KeymapAction,
    },
    /// Daemon action-grammar navigation (P6/T6.2 — see `ll_cli::cmd::nav`).
    /// Local-file preview only at this phase; never the daemon socket.
    Nav {
        /// The `nav` verb to run.
        #[command(subcommand)]
        action: cmd::nav::NavVerb,
    },
    /// Model registry + capability-floored routing (P7/T7.2 — see
    /// `ll_cli::cmd::model`). Local-file, never the daemon socket.
    Model {
        /// The `model` verb to run.
        #[command(subcommand)]
        action: cmd::model::ModelAction,
    },
    /// Capsule recall/remember (P7/T7.1-T7.2 — see `ll_cli::cmd::memory`).
    /// Local-file, never the daemon socket.
    Memory {
        /// The `memory` verb to run.
        #[command(subcommand)]
        action: cmd::memory::MemoryAction,
    },
    /// Capsule vault export + drift audit (P7/T7.1, the NA-1 metabolism
    /// gate — see `ll_cli::cmd::graph`). Local-file, never the daemon
    /// socket.
    Graph {
        /// The `graph` verb to run.
        #[command(subcommand)]
        action: cmd::graph::GraphAction,
    },
    /// Judged capsule TTL re-audit, driven by the real wall clock (P7-4,
    /// GATE-LL-6 — see `ll_cli::cmd::metabolize`). Local-file, never the
    /// daemon socket.
    Metabolize {
        /// Evaluate every currently-Authoritative capsule's TTL against the
        /// real wall clock and run a judged re-audit over any that have
        /// expired, minting a `metabolize.re_audit` receipt per capsule.
        #[arg(long)]
        re_audit: bool,
        /// Report what `--re-audit` would find without minting any receipt
        /// (read-only; touches neither the metabolize door nor a receipt
        /// chain).
        #[arg(long)]
        dry_run: bool,
    },
    /// Session-state snapshot `create|restore|verify` (P8/T8.2, GATE-LL-8
    /// "REMOTE" — see `ll_cli::cmd::snapshot`). Local-file, never the daemon
    /// socket at this build phase.
    Snapshot {
        /// The `snapshot` verb to run.
        #[command(subcommand)]
        action: cmd::snapshot::SnapshotAction,
    },
    /// The read-only watch lane: `start|stop|observe|approve` (P8/T8.2,
    /// GATE-LL-8 "REMOTE" — see `ll_cli::cmd::watch`). Structurally
    /// non-mutating; `approve` always refuses. Local-file, never the daemon
    /// socket at this build phase.
    Watch {
        /// The `watch` verb to run.
        #[command(subcommand)]
        action: cmd::watch::WatchAction,
    },
    /// Derived federation lens resolution (`DESIGN_ULTRAMAP_P0.md` §18 —
    /// see `ll_cli::cmd::ultramap`). Local-file, never the daemon socket.
    Ultramap {
        /// The `ultramap` verb to run.
        #[command(subcommand)]
        action: cmd::ultramap::UltramapAction,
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
    /// List bays the daemon has learned about (Socket API v1 `bay.list`).
    List,
    /// Read one bay's summary (Socket API v1 `bay.get`).
    Get {
        /// The bay to read.
        bay_id: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match cli.command {
        TopCommand::Bay {
            action: BayAction::Validate { all, dir, file },
        } => run_bay_validate(all, &dir, file.as_deref()),
        TopCommand::Bay {
            action: BayAction::List,
        } => with_client(|client| cmd::bay::run(client, json, cmd::bay::BaySocketAction::List)),
        TopCommand::Bay {
            action: BayAction::Get { bay_id },
        } => with_client(|client| cmd::bay::run(client, json, cmd::bay::BaySocketAction::Get { bay_id })),
        TopCommand::Loom { action } => with_client(|client| cmd::loom::run(client, json, action)),
        TopCommand::Pane { action } => with_client(|client| cmd::pane::run(client, json, action)),
        TopCommand::Wait { action } => with_client(|client| cmd::wait::run(client, json, action)),
        TopCommand::Readback { action } => with_client(|client| cmd::readback::run(client, json, action)),
        TopCommand::Dispatch { action } => with_client(|client| cmd::dispatch::run(client, json, action)),
        TopCommand::Events { action } => with_client(|client| cmd::events::run(client, json, action)),
        TopCommand::Receipt { action } => cmd::receipt::run(json, &action),
        TopCommand::Agent { action } => cmd::agent::run(json, &action),
        TopCommand::Skill { action } => cmd::skill::run(json, &action),
        TopCommand::Daemon { action } => cmd::daemon::run(json, &action),
        TopCommand::Just { action } => cmd::just::run(action),
        TopCommand::Runbook { action } => cmd::runbook::run(action),
        TopCommand::Fabric { action } => cmd::fabric::run(action),
        TopCommand::Status => with_client(|client| cmd::status::run(client, json)),
        TopCommand::Profile { action } => cmd::profile::run(action),
        TopCommand::Keymap { action } => cmd::keymap::run(action),
        TopCommand::Nav { action } => cmd::nav::run(action),
        TopCommand::Model { action } => cmd::model::run(json, &action),
        TopCommand::Memory { action } => cmd::memory::run(json, &action),
        TopCommand::Graph { action } => cmd::graph::run(json, &action),
        TopCommand::Metabolize { re_audit, dry_run } => cmd::metabolize::run(json, re_audit, dry_run),
        TopCommand::Snapshot { action } => cmd::snapshot::run(json, &action),
        TopCommand::Watch { action } => cmd::watch::run(json, &action),
        TopCommand::Ultramap { action } => cmd::ultramap::run(json, &action),
    }
}

/// Resolves the default socket path and connects, then hands the connected
/// [`LatticeClient`] to `f`. On a connection failure, prints a friendly
/// error to stderr and returns exit code `2` (the same usage/IO-error
/// convention `run_bay_validate` already established) without ever calling
/// `f`.
fn with_client<F: FnOnce(&mut LatticeClient) -> ExitCode>(f: F) -> ExitCode {
    let path = match default_socket_path() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("lattice: {err}");
            return ExitCode::from(2);
        }
    };
    match LatticeClient::connect(&path) {
        Ok(mut client) => f(&mut client),
        Err(err) => {
            eprintln!("lattice: {err}");
            ExitCode::from(2)
        }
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
