//! `lattice nav <verb>` — P6/T6.2 daemon action-grammar CLI surface
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §1.3/§4): `go`/`jumplist`
//! delegate to the real `ll_daemon::nav` action-grammar module (the typed
//! `NavAction` allowlist + `zellij_action_argv`, "the load-bearing seam");
//! `palette`/`loom-board` render the frozen `ll-navigator::drill` host-chord
//! constants directly (never an action, never gated, never receipted —
//! Zellij's own command palette and the bay-chord cheat sheet are host
//! affordances this CLI merely prints).
//!
//! # Why this noun (uniquely) links `ll-daemon` in production
//!
//! See this crate's `Cargo.toml` for the disclosed rationale: every other
//! daemon-backed noun (`pane`/`loom`/`bay`/`wait`/`dispatch`/`events`)
//! speaks `ll-protocol` directly over the socket, deliberately never
//! linking `ll-daemon`'s dispatch table into this binary. `ll_daemon::nav`
//! is a different shape entirely — a stateless, pure-fn action-grammar
//! module (typed allowlist + an injected `CommandRunner`, no
//! `TopicHub`/`ApiState` coupling), the sibling substrate `ll_daemon::
//! publisher` already is. This noun reaches only that narrow seam.
//!
//! # Live actuation is not yet wired (honest scope note)
//!
//! `ll_daemon::nav::ZellijActionSubstrate::emit` is gated behind a real
//! `ll_comms::dispatch::permit::SendPermit` (ruling-3036). Minting one
//! requires a live agent-authority `Decision` (`ll-agent`'s Stop-hook
//! precedence machinery) this CLI does not resolve at this phase —
//! fabricating one here would defeat the exact "authority is resolved,
//! never supplied" law that gate exists to enforce. `go`/`jumplist`
//! therefore always **preview**: every argv/chord this module renders is
//! computed by the real `ll_daemon::nav` functions from real, varying
//! input (never a canned string) — proving genuine delegation (the P5-3
//! law: no PENDING/`todo!()` stub) — while the live emission step stays
//! honestly unwired, exactly like `ll_daemon::publisher::
//! ZellijPipeSubstrate`, which likewise has no live `CommandRunner` caller
//! anywhere in this repo yet.

use std::process::ExitCode;

use clap::Subcommand;
use ll_daemon::nav::{
    bay_chord, palette_footer_hint, zellij_action_argv, BayPosition, EmittableNavAction, NavAction, Slot,
    PALETTE_CHORD,
};

/// The session name previewed argv is built against when no `--session`
/// flag is given: `$ZELLIJ_SESSION_NAME` if set, else this fixed
/// lattice-owned placeholder (a valid, non-forbidden session name so the
/// preview always renders even outside a live Zellij session).
const DEFAULT_PREVIEW_SESSION: &str = "ll-preview";

/// Exit code for a usage error (an unparsable target/slot/direction) — the
/// same convention `cmd::just`/`cmd::keymap`/`cmd::fabric` already
/// established.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// `lattice nav <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum NavVerb {
    /// Preview `zellij action go-to-tab <bay>` for `<bay>[.<slot>]` (a slot
    /// suffix renders the `Alt+g <letter>` sub-chord hint instead of an
    /// emitted action — spike truth (b) sealed law).
    Go {
        /// `<bay>` (`1..=11`) or `<bay>.<slot>` (slot = `l`/`t`/`b`/`g` or
        /// `left`/`topright`/`botright`/`glass`).
        target: String,
        /// Override the previewed session name.
        #[arg(long)]
        session: Option<String>,
    },
    /// Preview the jumplist round trip: go to `bay`, then return to
    /// `--origin`.
    Jumplist {
        /// The bay to jump to (`1..=11`).
        bay: u8,
        /// The bay to return to afterward (`1..=11`).
        #[arg(long)]
        origin: u8,
        /// Override the previewed session name.
        #[arg(long)]
        session: Option<String>,
    },
    /// Print the Command Palette host chord (never an action — Zellij's
    /// own palette, `ll-navigator::drill::PALETTE_CHORD`).
    Palette,
    /// Print every bay's `Alt+N` chord — the full 11-bay cheat sheet
    /// (`ll-navigator::drill::bay_chord`).
    LoomBoard,
}

/// Resolves the session name a real invocation would target: an explicit
/// `--session` flag, else `$ZELLIJ_SESSION_NAME`, else
/// [`DEFAULT_PREVIEW_SESSION`]. Reads the real environment — production
/// entry point only; hermetic tests call [`compute_go_preview`]/
/// [`compute_jumplist_preview`] directly with an explicit session string
/// instead (never through this function).
fn resolve_session(explicit: Option<String>) -> String {
    explicit
        .or_else(|| std::env::var("ZELLIJ_SESSION_NAME").ok())
        .unwrap_or_else(|| DEFAULT_PREVIEW_SESSION.to_string())
}

/// Parses a slot suffix: a single letter (`l`/`t`/`b`/`g`, via
/// [`Slot::parse_letter`]) or one of the full lower-case names
/// (`left`/`topright`/`botright`/`glass`, matching [`Slot`]'s own
/// `Display`).
fn parse_slot(raw: &str) -> Option<Slot> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    if let (Some(only), None) = (chars.next(), chars.next()) {
        return Slot::parse_letter(only);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "left" => Some(Slot::Left),
        "topright" => Some(Slot::TopRight),
        "botright" => Some(Slot::BotRight),
        "glass" => Some(Slot::Glass),
        _ => None,
    }
}

/// Parses a `lattice nav go` target (`"<bay>"` or `"<bay>.<slot>"`) into a
/// validated bay position plus an optional slot suffix.
fn parse_go_target(raw: &str) -> Result<(BayPosition, Option<Slot>), String> {
    let mut parts = raw.splitn(2, '.');
    let bay_part = parts.next().unwrap_or("").trim();
    let bay_n: u8 = bay_part.parse().map_err(|_| format!("'{bay_part}' is not a valid bay number"))?;
    let bay = BayPosition::new(bay_n).map_err(|err| err.to_string())?;
    let slot = match parts.next() {
        Some(raw_slot) => Some(parse_slot(raw_slot).ok_or_else(|| {
            format!("'{raw_slot}' is not a valid slot (use l/t/b/g or left/topright/botright/glass)")
        })?),
        None => None,
    };
    Ok((bay, slot))
}

/// The real, computed preview for `lattice nav go` — proves positive
/// delegation (A6): every field here is computed by the real
/// `ll_daemon::nav` seam from `target`, never a canned response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoPreview {
    /// The resolved bay number.
    pub bay: u8,
    /// The `zellij action go-to-tab <bay>` argv a live emission would run.
    pub go_argv: Vec<String>,
    /// The rendered `Alt+g <letter>` slot hint, present only when `target`
    /// carried a slot suffix.
    pub slot_hint: Option<String>,
}

/// Computes [`GoPreview`] for `target` against `session` — the pure,
/// hermetically testable half of [`run_go`].
///
/// # Errors
///
/// Returns a human-readable message if `target`/`session` fail to parse or
/// validate.
fn compute_go_preview(session: &str, target: &str) -> Result<GoPreview, String> {
    let (bay, slot) = parse_go_target(target)?;
    let go = EmittableNavAction::GoToTab(bay);
    let go_argv = zellij_action_argv(session, go).map_err(|err| err.to_string())?;
    let slot_hint = slot.map(|s| NavAction::FocusSlotChord(s).chord_hint().unwrap_or_default());
    Ok(GoPreview { bay: bay.get(), go_argv, slot_hint })
}

fn run_go(target: &str, session: Option<String>) -> ExitCode {
    let session = resolve_session(session);
    match compute_go_preview(&session, target) {
        Ok(preview) => {
            println!("PREVIEW bay={} zellij {}", preview.bay, preview.go_argv.join(" "));
            if let Some(hint) = &preview.slot_hint {
                println!("THEN PRESS {hint}");
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("lattice nav go: {msg}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

/// The real, computed preview for `lattice nav jumplist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumplistPreview {
    /// The `zellij action go-to-tab <bay>` step-1 argv.
    pub go_argv: Vec<String>,
    /// The `zellij action go-to-tab <origin>` step-2 (restore) argv.
    pub return_argv: Vec<String>,
}

/// Computes [`JumplistPreview`] — the pure, hermetically testable half of
/// [`run_jumplist`].
///
/// # Errors
///
/// Returns a human-readable message if `bay`/`origin`/`session` fail to
/// validate.
fn compute_jumplist_preview(session: &str, bay_n: u8, origin_n: u8) -> Result<JumplistPreview, String> {
    let bay = BayPosition::new(bay_n).map_err(|err| err.to_string())?;
    let origin = BayPosition::new(origin_n).map_err(|err| err.to_string())?;
    let go_argv =
        zellij_action_argv(session, EmittableNavAction::GoToTab(bay)).map_err(|err| err.to_string())?;
    let return_argv =
        zellij_action_argv(session, EmittableNavAction::GoToTab(origin)).map_err(|err| err.to_string())?;
    Ok(JumplistPreview { go_argv, return_argv })
}

fn run_jumplist(bay: u8, origin: u8, session: Option<String>) -> ExitCode {
    let session = resolve_session(session);
    match compute_jumplist_preview(&session, bay, origin) {
        Ok(preview) => {
            println!("PREVIEW step1 zellij {}", preview.go_argv.join(" "));
            println!("PREVIEW step2(return) zellij {}", preview.return_argv.join(" "));
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("lattice nav jumplist: {msg}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

fn run_palette() -> ExitCode {
    println!("PALETTE {PALETTE_CHORD} {}", palette_footer_hint());
    ExitCode::SUCCESS
}

fn run_loom_board() -> ExitCode {
    for n in BayPosition::MIN..=BayPosition::MAX {
        if let Ok(pos) = BayPosition::new(n) {
            println!("BAY {n} {}", bay_chord(pos));
        }
    }
    ExitCode::SUCCESS
}

/// Runs `lattice nav <verb>` — local-file/pure preview, never the daemon
/// socket (see the module docs' "live actuation is not yet wired" note).
#[must_use]
pub fn run(action: NavVerb) -> ExitCode {
    match action {
        NavVerb::Go { target, session } => run_go(&target, session),
        NavVerb::Jumplist { bay, origin, session } => run_jumplist(bay, origin, session),
        NavVerb::Palette => run_palette(),
        NavVerb::LoomBoard => run_loom_board(),
    }
}

#[cfg(test)]
mod tests {
    use ll_daemon::nav::{zellij_action_argv, BayPosition, EmittableNavAction, Slot};

    use super::{
        compute_go_preview, compute_jumplist_preview, parse_go_target, parse_slot, run, GoPreview, NavVerb,
        JumplistPreview,
    };

    const SESSION: &str = "ll-test";

    // ── parse_slot ────────────────────────────────────────────────────────

    #[test]
    fn parse_slot_accepts_every_single_letter() {
        assert_eq!(parse_slot("l"), Some(Slot::Left));
        assert_eq!(parse_slot("t"), Some(Slot::TopRight));
        assert_eq!(parse_slot("b"), Some(Slot::BotRight));
        assert_eq!(parse_slot("g"), Some(Slot::Glass));
    }

    #[test]
    fn parse_slot_accepts_full_lowercase_names() {
        assert_eq!(parse_slot("topright"), Some(Slot::TopRight));
        assert_eq!(parse_slot("glass"), Some(Slot::Glass));
    }

    #[test]
    fn parse_slot_full_names_are_case_insensitive() {
        assert_eq!(parse_slot("TopRight"), Some(Slot::TopRight));
    }

    #[test]
    fn parse_slot_rejects_unknown_word() {
        assert_eq!(parse_slot("sideways"), None);
    }

    #[test]
    fn parse_slot_rejects_unknown_single_letter() {
        assert_eq!(parse_slot("x"), None);
    }

    #[test]
    fn parse_slot_rejects_empty_string() {
        assert_eq!(parse_slot(""), None);
    }

    // ── parse_go_target ───────────────────────────────────────────────────

    #[test]
    fn parse_go_target_bay_only() {
        let (bay, slot) = parse_go_target("4").expect("valid");
        assert_eq!(bay.get(), 4);
        assert_eq!(slot, None);
    }

    #[test]
    fn parse_go_target_bay_and_letter_slot() {
        let (bay, slot) = parse_go_target("4.t").expect("valid");
        assert_eq!(bay.get(), 4);
        assert_eq!(slot, Some(Slot::TopRight));
    }

    #[test]
    fn parse_go_target_bay_and_full_word_slot() {
        let (bay, slot) = parse_go_target("11.glass").expect("valid");
        assert_eq!(bay.get(), 11);
        assert_eq!(slot, Some(Slot::Glass));
    }

    #[test]
    fn parse_go_target_rejects_bay_zero() {
        assert!(parse_go_target("0").is_err());
    }

    #[test]
    fn parse_go_target_rejects_bay_out_of_range() {
        assert!(parse_go_target("12").is_err());
    }

    #[test]
    fn parse_go_target_rejects_non_numeric_bay() {
        assert!(parse_go_target("abc").is_err());
    }

    #[test]
    fn parse_go_target_rejects_unknown_slot() {
        assert!(parse_go_target("4.zzz").is_err());
    }

    #[test]
    fn parse_go_target_trims_surrounding_whitespace_on_bay() {
        let (bay, _) = parse_go_target(" 5 ").expect("valid");
        assert_eq!(bay.get(), 5);
    }

    // ── compute_go_preview: real, varying delegation (A6) ───────────────────

    #[test]
    fn go_preview_bay_only_has_no_slot_hint() {
        let preview = compute_go_preview(SESSION, "4").expect("valid");
        assert_eq!(preview.bay, 4);
        assert_eq!(preview.slot_hint, None);
    }

    #[test]
    fn go_preview_with_slot_renders_the_alt_g_hint() {
        let preview = compute_go_preview(SESSION, "4.t").expect("valid");
        assert_eq!(preview.slot_hint, Some("Alt+g t".to_string()));
    }

    #[test]
    fn go_preview_argv_matches_the_real_daemon_seam_directly() {
        // The strongest possible A6 proof: cross-check against
        // `ll_daemon::nav::zellij_action_argv` called directly with the
        // same inputs -- this module must never re-derive its own,
        // divergent argv logic.
        let preview = compute_go_preview(SESSION, "4").expect("valid");
        let bay = BayPosition::new(4).expect("valid");
        let expected = zellij_action_argv(SESSION, EmittableNavAction::GoToTab(bay)).expect("valid");
        assert_eq!(preview.go_argv, expected);
    }

    #[test]
    fn go_preview_varies_correctly_across_every_bay() {
        for n in 1..=11u8 {
            let preview = compute_go_preview(SESSION, &n.to_string()).expect("valid");
            assert_eq!(preview.bay, n);
            assert!(preview.go_argv.iter().any(|arg| arg == &n.to_string()));
        }
    }

    #[test]
    fn go_preview_varies_correctly_across_every_slot() {
        let expected = [
            ("4.l", "Alt+g l"),
            ("4.t", "Alt+g t"),
            ("4.b", "Alt+g b"),
            ("4.g", "Alt+g g"),
        ];
        for (target, hint) in expected {
            let preview = compute_go_preview(SESSION, target).expect("valid");
            assert_eq!(preview.slot_hint, Some(hint.to_string()));
        }
    }

    #[test]
    fn go_preview_rejects_invalid_target_with_a_message_naming_the_bad_input() {
        let err = compute_go_preview(SESSION, "99").expect_err("out of range");
        assert!(err.contains("99") || err.to_lowercase().contains("bay position"));
    }

    #[test]
    fn go_preview_refuses_the_forbidden_stellar_bee_session() {
        let err = compute_go_preview("stellar-bee", "4").expect_err("refused");
        assert!(err.to_lowercase().contains("stellar-bee") || err.to_lowercase().contains("refus"));
    }

    #[test]
    fn go_preview_is_deterministic_for_the_same_inputs() {
        let a = compute_go_preview(SESSION, "6.b").expect("valid");
        let b = compute_go_preview(SESSION, "6.b").expect("valid");
        assert_eq!(a, b);
    }

    // ── compute_jumplist_preview ─────────────────────────────────────────

    #[test]
    fn jumplist_preview_builds_both_argv_steps() {
        let preview = compute_jumplist_preview(SESSION, 6, 2).expect("valid");
        assert!(preview.go_argv.iter().any(|a| a == "6"));
        assert!(preview.return_argv.iter().any(|a| a == "2"));
    }

    #[test]
    fn jumplist_preview_matches_the_real_daemon_seam_directly() {
        let preview = compute_jumplist_preview(SESSION, 3, 9).expect("valid");
        let go_expected =
            zellij_action_argv(SESSION, EmittableNavAction::GoToTab(BayPosition::new(3).expect("valid")))
                .expect("valid");
        let return_expected =
            zellij_action_argv(SESSION, EmittableNavAction::GoToTab(BayPosition::new(9).expect("valid")))
                .expect("valid");
        assert_eq!(preview.go_argv, go_expected);
        assert_eq!(preview.return_argv, return_expected);
    }

    #[test]
    fn jumplist_preview_rejects_an_out_of_range_bay() {
        assert!(compute_jumplist_preview(SESSION, 0, 2).is_err());
    }

    #[test]
    fn jumplist_preview_rejects_an_out_of_range_origin() {
        assert!(compute_jumplist_preview(SESSION, 4, 12).is_err());
    }

    #[test]
    fn jumplist_preview_two_distinct_bay_origin_pairs_produce_distinct_previews() {
        let a = compute_jumplist_preview(SESSION, 1, 2).expect("valid");
        let b = compute_jumplist_preview(SESSION, 3, 4).expect("valid");
        assert_ne!(a, b);
    }

    // ── run(): exit codes over the clap surface ─────────────────────────

    fn code_str(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(std::process::ExitCode::SUCCESS)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(super::USAGE_ERROR_EXIT_CODE))
    }

    #[test]
    fn run_go_with_a_valid_target_succeeds() {
        let code = run(NavVerb::Go { target: "4".to_string(), session: Some(SESSION.to_string()) });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_go_with_an_invalid_target_is_a_usage_error() {
        let code = run(NavVerb::Go { target: "0".to_string(), session: Some(SESSION.to_string()) });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_jumplist_with_valid_bays_succeeds() {
        let code = run(NavVerb::Jumplist { bay: 5, origin: 1, session: Some(SESSION.to_string()) });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_jumplist_with_an_invalid_origin_is_a_usage_error() {
        let code = run(NavVerb::Jumplist { bay: 5, origin: 0, session: Some(SESSION.to_string()) });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_palette_always_succeeds() {
        assert_eq!(code_str(run(NavVerb::Palette)), success());
    }

    #[test]
    fn run_loom_board_always_succeeds() {
        assert_eq!(code_str(run(NavVerb::LoomBoard)), success());
    }

    // ── NavVerb plumbing ──────────────────────────────────────────────────

    #[test]
    fn nav_verb_variants_are_equatable() {
        assert_eq!(NavVerb::Palette, NavVerb::Palette);
        assert_ne!(
            NavVerb::Go { target: "1".to_string(), session: None },
            NavVerb::Go { target: "2".to_string(), session: None }
        );
    }

    #[test]
    fn nav_verb_is_cloneable() {
        let verb = NavVerb::LoomBoard;
        let cloned = verb.clone();
        assert_eq!(verb, cloned);
    }

    #[test]
    fn go_preview_struct_is_cloneable_and_debug() {
        let preview = GoPreview { bay: 1, go_argv: vec!["action".to_string()], slot_hint: None };
        let cloned = preview.clone();
        assert_eq!(preview, cloned);
        assert!(!format!("{preview:?}").is_empty());
    }

    #[test]
    fn jumplist_preview_struct_is_cloneable_and_debug() {
        let preview = JumplistPreview { go_argv: vec!["a".to_string()], return_argv: vec!["b".to_string()] };
        let cloned = preview.clone();
        assert_eq!(preview, cloned);
        assert!(!format!("{preview:?}").is_empty());
    }
}
