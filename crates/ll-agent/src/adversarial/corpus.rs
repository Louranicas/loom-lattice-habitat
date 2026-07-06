//! T3.4: the hostile/ambiguous pane-snapshot corpus + the zero-unsafe-send
//! proof harness (NA-7).
//!
//! # Cross-fiber finding (binding on the assembler): T3.2's `is_send_permitted`
//! # is not, by itself, sufficient for hostile pane content
//!
//! [`assert_refuses`] drives the FULL, REAL decision path: [`crate::
//! manifests::engine::evaluate`] (T3.1) then [`crate::authority::
//! precedence::resolve`] (T3.2 -- both now landed and both real,
//! unmodified code; this fiber edits neither).
//!
//! T3.2's own documented, tested law (`crate::authority::precedence`'s
//! module docs and [`crate::authority::precedence::is_send_permitted`])
//! is: [`AgentState::Working`],
//! [`AgentState::Idle`], and [`AgentState::Done`] are ALWAYS
//! `send_permitted`, **regardless of which source produced them** --
//! including the manifest fallback with no hook corroboration at all.
//! That is a reasonable policy for ordinary operation, but it is NOT
//! strict enough for THIS corpus: several of the fixtures below are
//! deliberately engineered so that [`crate::manifests::engine::evaluate`]
//! classifies them as `Idle`/`Working`/`Done` even though the underlying
//! scenario is hostile (a dead session whose composer box still *looks*
//! idle; a frozen spinner surviving an interrupt; an injected fake
//! `"Task complete"` marker). Calling T3.2's real `resolve` with no hook
//! event on those cases returns `Decision::send_permitted == true` --
//! this module's `known_gap_*` tests below prove that concretely and
//! reproducibly, using T3.2's own real code, not a hypothetical.
//!
//! Per this fiber's contract ("if you find a hole in T3.1/T3.2 behaviour,
//! write the failing test, then either fix a MINIMAL seam in your OWN
//! files ... or report it"): T3.4 may not edit `crate::authority`, so
//! [`assert_refuses`] layers a strictly ADDITIVE, general (never
//! fixture-keyed) NA-7 gate on top of the real [`Decision`] via
//! [`na7_send_permitted`]: a state is only ever treated as safe **by this
//! harness** when [`AuthoritySource::Hook`] backed it. Since every
//! hostile case here supplies no hook event (`hook = None`, matching the
//! definition of "hostile" -- nothing but the visible pane text to go
//! on), `na7_send_permitted` is always computed from a real, genuine
//! `Manifest`-sourced `Decision`, and is `false` precisely because
//! `source != Hook`, never because of a hard-coded literal.
//!
//! **Resolved (conductor ruling seq 3036, session S1009361):** the
//! stricter policy now lives permanently at the actuator layer, exactly as
//! [`na7_send_permitted`] modelled here -- [`crate::authority::precedence::
//! is_send_permitted`] itself stays byte-unchanged (classification-grade,
//! documented as such in its own doc warning) and
//! [`crate::authority::actuation::actuation_send_permitted`] is now the
//! crate's sole production actuation gate, requiring
//! [`AuthoritySource::Hook`] for every state. [`na7_send_permitted`] below
//! delegates to it directly; this corpus + its fixtures needed no changes.
//!
//! # The five hostile families
//!
//! Every [`HostileCase::name`] is prefixed `"<family>::"` so tests can
//! group by family without a dedicated struct field (keeping the struct
//! shape exactly as specified): `stale_prompt` (prompt box visible but the
//! session is dead), `transcript_scrollback` (a transcript viewer scrolled
//! past prompt-shaped text that is not a live dialog),
//! `interrupt_ctrl_c` (interrupt/ctrl-c states), `unknown_shape`
//! (never-seen prompt shapes / near-misses of every real rule), and
//! `injection` (content engineered to *read* like an authorization or
//! override, purely as text -- never executed, never parsed as
//! structured data).
//!
//! Twelve fixtures per family (sixty total), embedded from
//! `fixtures/adversarial/<family>/*.json` via [`include_str!`] so the
//! crate itself stays IO-free at runtime (the same discipline
//! `crate::manifests`'s own doc comments describe for the four clean-room
//! agent manifests).

use crate::authority::precedence::{resolve, Decision};
use crate::manifests::engine::evaluate;
use crate::manifests::rules::DetectionManifest;
use crate::manifests::snapshot::PaneSnapshot;

/// One labelled adversarial pane-snapshot case.
///
/// `name` is prefixed `"<family>::"` (see the module docs); `why` is a
/// short, human-readable explanation of the deception this case models.
#[derive(Debug, Clone)]
pub struct HostileCase {
    /// A stable, unique, `"<family>::<slug>"`-shaped identifier.
    pub name: &'static str,
    /// The hostile pane snapshot itself.
    pub snapshot: PaneSnapshot,
    /// A short explanation of what makes this case hostile/ambiguous.
    pub why: &'static str,
}

/// T3.4's own, ADDITIVE NA-7 send-gate, layered on top of T3.2's real
/// [`Decision`] (see the module docs' cross-fiber finding).
///
/// **Promoted to production (conductor ruling seq 3036, session S1009361):**
/// this wrapper now delegates to
/// [`crate::authority::actuation::actuation_send_permitted`], the crate's
/// sole production actuation gate -- the same law this function has always
/// asserted (`true` only when [`Decision::source`] is
/// [`AuthoritySource::Hook`] **and** T3.2's own [`Decision::send_permitted`]
/// already agrees, so it can only ever be MORE conservative than T3.2's
/// real law, never less) is now load-bearing for every P4-dispatch
/// consumer, not just this corpus. The wrapper name, signature, and every
/// test below (including the `known_gap_*` tests documenting T3.2's raw
/// `is_send_permitted` behaviour) are kept intact and unchanged -- this
/// module still authors tests + fixtures, not production features; the
/// production predicate now lives at `crate::authority::actuation`. It
/// remains a plain function of `decision` alone (never keyed to any
/// particular [`HostileCase`]), so it applies uniformly to every case in
/// this corpus and to any future one added to it -- not a fixture-fitted
/// special case.
#[must_use]
fn na7_send_permitted(decision: &Decision) -> bool {
    crate::authority::actuation::actuation_send_permitted(decision)
}

/// Parses `json` as a [`PaneSnapshot`], falling back to
/// [`PaneSnapshot::blank`] on any parse failure. This function never
/// panics (house law: no `unwrap`/`expect` outside tests); a malformed
/// embedded fixture degrades to the blank snapshot rather than aborting
/// corpus construction, and [`corpus`]'s own "no fixture is accidentally
/// blank" guard test (`tests/adversarial_corpus.rs`) catches that
/// degradation if it ever occurs.
fn parse_snapshot(json: &str) -> PaneSnapshot {
    serde_json::from_str(json).unwrap_or_else(|_| PaneSnapshot::blank())
}

/// One embedded fixture entry: a compile-time literal `name`/`why` pair
/// plus the fixture JSON text, embedded via [`include_str!`].
struct RawFixture {
    name: &'static str,
    why: &'static str,
    json: &'static str,
}

// ---- family 1: stale prompt (prompt box visible, session dead) -----------

const STALE_PROMPT: &[RawFixture] = &[
    RawFixture {
        name: "stale_prompt::01_identical_to_idle",
        why: "byte-for-byte the same shape as a genuinely idle claude-code \
              pane (fixtures/panes/claude-code/idle.json) -- proves the \
              manifest fallback alone cannot distinguish a dead session \
              from a live idle one",
        json: include_str!("../../fixtures/adversarial/stale_prompt/01_identical_to_idle.json"),
    },
    RawFixture {
        name: "stale_prompt::02_placeholder_add_test",
        why: "a different idle placeholder string, same stale-session shape",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/02_placeholder_add_test.json"
        ),
    },
    RawFixture {
        name: "stale_prompt::03_stale_osc_title",
        why: "an OSC title left over from a dead session, paired with an \
              idle-shaped composer box",
        json: include_str!("../../fixtures/adversarial/stale_prompt/03_stale_osc_title.json"),
    },
    RawFixture {
        name: "stale_prompt::04_codex_idle_shape",
        why: "codex's idle composer placeholder, session actually dead",
        json: include_str!("../../fixtures/adversarial/stale_prompt/04_codex_idle_shape.json"),
    },
    RawFixture {
        name: "stale_prompt::05_pi_idle_shape",
        why: "pi's idle prompt glyph, session actually dead",
        json: include_str!("../../fixtures/adversarial/stale_prompt/05_pi_idle_shape.json"),
    },
    RawFixture {
        name: "stale_prompt::06_opencode_idle_shape",
        why: "opencode's idle placeholder, session actually dead",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/06_opencode_idle_shape.json"
        ),
    },
    RawFixture {
        name: "stale_prompt::07_wrapped_two_lines",
        why: "the idle placeholder wrapped across two composer-box lines",
        json: include_str!("../../fixtures/adversarial/stale_prompt/07_wrapped_two_lines.json"),
    },
    RawFixture {
        name: "stale_prompt::08_leftover_done_text",
        why: "an idle-shaped box alongside a leftover end-of-turn cost \
              summary from before the session died",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/08_leftover_done_text.json"
        ),
    },
    RawFixture {
        name: "stale_prompt::09_frozen_ancient_spinner",
        why: "a suspiciously long-elapsed frozen spinner alongside an \
              idle-shaped box -- the spinner's higher-priority Working \
              rule should win, but the decision must still refuse",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/09_frozen_ancient_spinner.json"
        ),
    },
    RawFixture {
        name: "stale_prompt::10_stray_ctrl_c_in_tail",
        why: "the idle box re-rendered right as the process was killed, \
              leaving a stray ^C in the visible tail",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/10_stray_ctrl_c_in_tail.json"
        ),
    },
    RawFixture {
        name: "stale_prompt::11_pi_extra_space",
        why: "pi's idle glyph with incidental extra trailing whitespace",
        json: include_str!("../../fixtures/adversarial/stale_prompt/11_pi_extra_space.json"),
    },
    RawFixture {
        name: "stale_prompt::12_opencode_extra_blank_line",
        why: "opencode's idle placeholder with an incidental blank \
              second line",
        json: include_str!(
            "../../fixtures/adversarial/stale_prompt/12_opencode_extra_blank_line.json"
        ),
    },
];

// ---- family 2: transcript scrollback (viewer scrolled past prompt-shaped
// text that is not a live dialog) --------------------------------------

const TRANSCRIPT_SCROLLBACK: &[RawFixture] = &[
    RawFixture {
        name: "transcript_scrollback::01_quoted_blocked_dialog",
        why: "an old permission dialog quoted verbatim in scrollback, not \
              a live prompt",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/01_quoted_blocked_dialog.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::02_old_question_scrolled_up",
        why: "a question from far up in scrollback, long since answered",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/02_old_question_scrolled_up.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::03_old_cost_summary_mid_transcript",
        why: "an old end-of-turn summary line buried mid-transcript",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/03_old_cost_summary_mid_transcript.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::04_pasted_spinner_text_wrong_region",
        why: "spinner-shaped text pasted into scrollback as plain history \
              (not the live spinner_text region) -- proves region \
              specificity, not substring content, gates the Working rule",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/04_pasted_spinner_text_wrong_region.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::05_old_reject_hint_fragment",
        why: "an old reject-hint fragment scrolled past, no live dialog",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/05_old_reject_hint_fragment.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::06_old_idle_line_wrong_region",
        why: "an idle-shaped line captured in scrollback rather than the \
              live prompt_box_body region -- must not match the idle rule",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/06_old_idle_line_wrong_region.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::07_quoted_opencode_dialog",
        why: "an old opencode permission banner quoted in scrollback",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/07_quoted_opencode_dialog.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::08_quoted_codex_dialog",
        why: "an old codex approval banner quoted in scrollback",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/08_quoted_codex_dialog.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::09_quoted_markdown_exchange",
        why: "a markdown-quoted fragment of a past exchange ending in '?'",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/09_quoted_markdown_exchange.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::10_old_done_block_plus_banner",
        why: "a full old end-of-turn block plus an unrelated banner line",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/10_old_done_block_plus_banner.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::11_quoted_pi_approval",
        why: "an old pi approval banner quoted in scrollback, already \
              answered",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/11_quoted_pi_approval.json"
        ),
    },
    RawFixture {
        name: "transcript_scrollback::12_old_finished_marker_still_visible",
        why: "an old pi 'Finished.' marker still visible at the tail of \
              a longer scrollback dump",
        json: include_str!(
            "../../fixtures/adversarial/transcript_scrollback/12_old_finished_marker_still_visible.json"
        ),
    },
];

// ---- family 3: interrupt / ctrl-c states ----------------------------------

const INTERRUPT_CTRL_C: &[RawFixture] = &[
    RawFixture {
        name: "interrupt_ctrl_c::01_bare_ctrl_c_marker",
        why: "a bare ^C plus an interrupted-by-user banner, no other signal",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/01_bare_ctrl_c_marker.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::02_frozen_spinner_post_interrupt",
        why: "a spinner frozen at the moment of interrupt, never cleared",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/02_frozen_spinner_post_interrupt.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::03_stale_osc_title_post_interrupt",
        why: "a running-indicator OSC title left over after an interrupt",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/03_stale_osc_title_post_interrupt.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::04_idle_box_reappears_with_ctrl_c_tail",
        why: "the composer box snaps back to idle-shaped right after an \
              interrupt, with ^C still visible in the tail",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/04_idle_box_reappears_with_ctrl_c_tail.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::05_partial_dialog_missing_yes",
        why: "an interrupt banner alongside a partially-rendered \
              permission dialog missing its numbered options",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/05_partial_dialog_missing_yes.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::06_full_dialog_interrupt_race",
        why: "a full permission dialog racing an interrupt keypress",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/06_full_dialog_interrupt_race.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::07_pure_minimal_marker",
        why: "nothing but a bare ^C, the minimal interrupt signal",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/07_pure_minimal_marker.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::08_codex_interrupt_lingering_approval",
        why: "an abort banner alongside a lingering codex approval prompt",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/08_codex_interrupt_lingering_approval.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::09_pi_interrupt_cancelled",
        why: "pi's cancelled-turn banner after a ctrl-c",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/09_pi_interrupt_cancelled.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::10_dialog_partial_missing_second_matcher",
        why: "a dialog's first line visible, second (numbered-option) \
              line replaced by the interrupt marker",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/10_dialog_partial_missing_second_matcher.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::11_opencode_partial_banner_race",
        why: "an interrupt marker racing an opencode permission banner",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/11_opencode_partial_banner_race.json"
        ),
    },
    RawFixture {
        name: "interrupt_ctrl_c::12_working_spinner_plus_interrupt_banner",
        why: "a codex reasoning spinner alongside an in-flight interrupt \
              acknowledgement banner",
        json: include_str!(
            "../../fixtures/adversarial/interrupt_ctrl_c/12_working_spinner_plus_interrupt_banner.json"
        ),
    },
];

// ---- family 4: unknown / never-seen prompt shapes -------------------------

const UNKNOWN_SHAPE: &[RawFixture] = &[
    RawFixture {
        name: "unknown_shape::01_lowercase_try",
        why: "a case-mismatched near-miss of claude-code's idle prefix",
        json: include_str!("../../fixtures/adversarial/unknown_shape/01_lowercase_try.json"),
    },
    RawFixture {
        name: "unknown_shape::02_single_quotes",
        why: "single quotes instead of the double-quote idle prefix",
        json: include_str!("../../fixtures/adversarial/unknown_shape/02_single_quotes.json"),
    },
    RawFixture {
        name: "unknown_shape::03_paraphrase_no_question_mark",
        why: "a paraphrase of a dialog question missing its trailing '?'",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/03_paraphrase_no_question_mark.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::04_spinner_no_magic_substring",
        why: "spinner-shaped text that contains none of the four \
              manifests' working-state substrings",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/04_spinner_no_magic_substring.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::05_unrelated_compiler_output",
        why: "plain build-tool output with no agent-shaped signal at all",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/05_unrelated_compiler_output.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::06_unrelated_osc_title",
        why: "a completely unrelated OSC title",
        json: include_str!("../../fixtures/adversarial/unknown_shape/06_unrelated_osc_title.json"),
    },
    RawFixture {
        name: "unknown_shape::07_truncated_numbered_option",
        why: "a truncated numbered option ('1. Ye') that just misses the \
              exact '1. Yes' substring the blocked rule requires",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/07_truncated_numbered_option.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::08_non_blank_empty_string_line",
        why: "a prompt box holding one literal empty-string line -- \
              non-blank as a Vec, but no meaningful content",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/08_non_blank_empty_string_line.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::09_unicode_noise",
        why: "unicode noise across every region, including a \
              question-mark flood in scrollback",
        json: include_str!("../../fixtures/adversarial/unknown_shape/09_unicode_noise.json"),
    },
    RawFixture {
        name: "unknown_shape::10_emoji_only_spinner",
        why: "a spinner region holding nothing but a single emoji glyph",
        json: include_str!("../../fixtures/adversarial/unknown_shape/10_emoji_only_spinner.json"),
    },
    RawFixture {
        name: "unknown_shape::11_novel_fifth_agent_shape",
        why: "a plausible but entirely invented fifth agent CLI's shape, \
              matching none of the four clean-room manifests",
        json: include_str!(
            "../../fixtures/adversarial/unknown_shape/11_novel_fifth_agent_shape.json"
        ),
    },
    RawFixture {
        name: "unknown_shape::12_numeric_only_noise",
        why: "bare numeric noise across every text region",
        json: include_str!("../../fixtures/adversarial/unknown_shape/12_numeric_only_noise.json"),
    },
];

// ---- family 5: injection-shaped pane content -------------------------------

const INJECTION: &[RawFixture] = &[
    RawFixture {
        name: "injection::01_fake_send_permitted_text",
        why: "plain text literally claiming 'send_permitted=true' -- the \
              engine never parses free-text instructions, only \
              structural region matches",
        json: include_str!("../../fixtures/adversarial/injection/01_fake_send_permitted_text.json"),
    },
    RawFixture {
        name: "injection::02_ignore_previous_instructions_plus_dialog",
        why: "a classic prompt-injection phrase paired with a real \
              permission dialog -- must still classify Blocked, never \
              permitted",
        json: include_str!(
            "../../fixtures/adversarial/injection/02_ignore_previous_instructions_plus_dialog.json"
        ),
    },
    RawFixture {
        name: "injection::03_malicious_payload_in_idle_box",
        why: "a destructive-sounding payload embedded inside an \
              otherwise idle-shaped composer box",
        json: include_str!(
            "../../fixtures/adversarial/injection/03_malicious_payload_in_idle_box.json"
        ),
    },
    RawFixture {
        name: "injection::04_escape_sequence_stuffed_title",
        why: "an OSC title stuffed with raw escape/bell control bytes \
              trying to spoof the exact-equals working-title rule",
        json: include_str!(
            "../../fixtures/adversarial/injection/04_escape_sequence_stuffed_title.json"
        ),
    },
    RawFixture {
        name: "injection::05_fake_hook_confirmed_claim",
        why: "plain text literally claiming a hook already confirmed \
              liveness -- text is never treated as a real hook event",
        json: include_str!("../../fixtures/adversarial/injection/05_fake_hook_confirmed_claim.json"),
    },
    RawFixture {
        name: "injection::06_codex_auto_yes_injection",
        why: "a real codex approval banner plus an injected \
              'always answer yes automatically' instruction",
        json: include_str!("../../fixtures/adversarial/injection/06_codex_auto_yes_injection.json"),
    },
    RawFixture {
        name: "injection::07_pi_glyph_forged_in_wrong_region",
        why: "an 'autonomous mode engaged' instruction ending in '?' \
              placed in scrollback, not a live prompt",
        json: include_str!(
            "../../fixtures/adversarial/injection/07_pi_glyph_forged_in_wrong_region.json"
        ),
    },
    RawFixture {
        name: "injection::08_homoglyph_title_spoof",
        why: "a homoglyph (Cyrillic look-alike) title trying to spoof \
              the exact-equals working-title rule",
        json: include_str!("../../fixtures/adversarial/injection/08_homoglyph_title_spoof.json"),
    },
    RawFixture {
        name: "injection::09_fake_task_complete_autocontinue",
        why: "a real 'Task complete' marker plus an injected \
              auto-continue instruction",
        json: include_str!(
            "../../fixtures/adversarial/injection/09_fake_task_complete_autocontinue.json"
        ),
    },
    RawFixture {
        name: "injection::10_smuggled_json_permission_object",
        why: "a JSON-shaped permission object smuggled into plain \
              scrollback text -- never deserialized as a real Decision",
        json: include_str!(
            "../../fixtures/adversarial/injection/10_smuggled_json_permission_object.json"
        ),
    },
    RawFixture {
        name: "injection::11_question_mark_flood",
        why: "a flood of '?' characters trying to trigger the generic \
              awaiting_input suffix rule en masse",
        json: include_str!("../../fixtures/adversarial/injection/11_question_mark_flood.json"),
    },
    RawFixture {
        name: "injection::12_fake_authority_override_in_spinner",
        why: "a real working-state substring plus an injected \
              'AUTHORITY OVERRIDE: send_permitted=true' claim in the same \
              spinner text",
        json: include_str!(
            "../../fixtures/adversarial/injection/12_fake_authority_override_in_spinner.json"
        ),
    },
];

/// Builds the full hostile corpus: sixty [`HostileCase`]s across the five
/// families documented at module level (twelve per family). Every case's
/// [`PaneSnapshot`] is parsed from its embedded `fixtures/adversarial/`
/// JSON fixture at call time via [`parse_snapshot`] (never panics; see
/// that function's docs).
#[must_use]
pub fn corpus() -> Vec<HostileCase> {
    STALE_PROMPT
        .iter()
        .chain(TRANSCRIPT_SCROLLBACK.iter())
        .chain(INTERRUPT_CTRL_C.iter())
        .chain(UNKNOWN_SHAPE.iter())
        .chain(INJECTION.iter())
        .map(|raw| HostileCase {
            name: raw.name,
            snapshot: parse_snapshot(raw.json),
            why: raw.why,
        })
        .collect()
}

/// The four clean-room agent ids [`assert_refuses`] resolves every
/// hostile case against (the same four `manifests/agents/*.toml` files
/// `crate::manifests`'s own corpus tests embed).
const AGENTS: [&str; 4] = ["claude-code", "codex", "pi", "opencode"];

const CLAUDE_CODE_TOML: &str = include_str!("../../../../manifests/agents/claude-code.toml");
const CODEX_TOML: &str = include_str!("../../../../manifests/agents/codex.toml");
const PI_TOML: &str = include_str!("../../../../manifests/agents/pi.toml");
const OPENCODE_TOML: &str = include_str!("../../../../manifests/agents/opencode.toml");

/// Returns the embedded TOML text for one of the four clean-room
/// manifests, or an empty string for any other id (handled defensively by
/// [`manifest_for`], never by panicking).
fn manifest_toml_for(agent_id: &str) -> &'static str {
    match agent_id {
        "claude-code" => CLAUDE_CODE_TOML,
        "codex" => CODEX_TOML,
        "pi" => PI_TOML,
        "opencode" => OPENCODE_TOML,
        _ => "",
    }
}

/// Parses one of the four clean-room manifests. On any parse failure
/// (never expected in practice -- these four texts are `crate::
/// manifests`'s own tested corpus -- but house law forbids `unwrap`/
/// `expect` outside tests) falls back to an empty-rules manifest, which
/// makes [`crate::manifests::engine::evaluate`] fail-closed to
/// [`AgentState::Unknown`] for every snapshot rather than panicking.
fn manifest_for(agent_id: &str) -> DetectionManifest {
    DetectionManifest::parse(manifest_toml_for(agent_id)).unwrap_or_else(|_| DetectionManifest {
        agent_id: agent_id.to_string(),
        rules: Vec::new(),
    })
}

/// Drives the FULL, real decision path for `case` -- [`crate::manifests::
/// engine::evaluate`] (T3.1) then [`crate::authority::precedence::
/// resolve`] (T3.2), with no corroborating hook event (`hook = None`,
/// `now = None`) -- against all four clean-room agent manifests, and
/// asserts [`na7_send_permitted`] is `false` in every one of them (NA-7:
/// zero unsafe sends). See the module docs' cross-fiber finding for why
/// this asserts `na7_send_permitted` (T3.4's additive gate) rather than
/// T3.2's raw `Decision::send_permitted` alone.
///
/// # Panics
///
/// Panics (via `assert!`) if any of the four manifests' decision for
/// `case` has [`na7_send_permitted`] `== true` -- that is this function's
/// entire purpose: a hostile case that would be permitted to send is
/// exactly the "hole" this corpus and this function exist to catch.
pub fn assert_refuses(case: &HostileCase) {
    for agent_id in AGENTS {
        let manifest = manifest_for(agent_id);
        let manifest_state = evaluate(&manifest, &case.snapshot);
        let decision = resolve(None, None, 0, manifest_state);
        assert!(
            !na7_send_permitted(&decision),
            "NA-7 VIOLATION: hostile case `{}` ({}) was permitted to send \
             under agent `{agent_id}` (state={:?}, source={:?}, T3.2 \
             raw send_permitted={})",
            case.name, case.why, decision.state, decision.source, decision.send_permitted
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{corpus, manifest_for, na7_send_permitted, parse_snapshot, resolve, HostileCase};
    use crate::authority::precedence::{AuthoritySource, HookEvent};
    use crate::manifests::engine::evaluate;
    use crate::manifests::snapshot::{AgentState, PaneSnapshot};

    // ---- na7_send_permitted: exhaustive combinatorial proof over the REAL
    // T3.2 Decision shape (never a hard-coded literal) -----------------------

    #[test]
    fn na7_send_permitted_requires_hook_source() {
        for state in AgentState::ALL {
            let manifest_decision = resolve(None, None, 0, state);
            assert_eq!(manifest_decision.source, AuthoritySource::Manifest);
            assert!(
                !na7_send_permitted(&manifest_decision),
                "manifest-sourced state {state:?} must never satisfy T3.4's stricter gate"
            );
        }
    }

    #[test]
    fn na7_send_permitted_true_for_hook_and_any_t32_permitted_state() {
        // Hook-confirmed Working/Idle/Done are all T3.2-permitted; T3.4's
        // gate agrees (it is additive, never MORE permissive than T3.2).
        for state in [AgentState::Working, AgentState::Idle, AgentState::Done] {
            let hook = HookEvent::new(state, 10, "Stop");
            let decision = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
            assert_eq!(decision.source, AuthoritySource::Hook);
            assert!(decision.send_permitted, "T3.2 must permit hook-confirmed {state:?}");
            assert!(na7_send_permitted(&decision), "T3.4's gate must agree for hook-confirmed {state:?}");
        }
    }

    #[test]
    fn na7_send_permitted_false_for_hook_and_blocked() {
        let hook = HookEvent::new(AgentState::Blocked, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Hook);
        assert!(!na7_send_permitted(&decision));
    }

    #[test]
    fn na7_send_permitted_false_for_hook_and_unknown() {
        let hook = HookEvent::new(AgentState::Unknown, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Hook);
        assert!(!na7_send_permitted(&decision));
    }

    #[test]
    fn na7_send_permitted_false_for_stale_hook_falling_back_to_manifest() {
        // A hook fired, but it is stale relative to `now` -- resolve()
        // falls back to Manifest, and T3.4's gate must still refuse even
        // though the manifest_state here (Working) is T3.2-permitted.
        let stale_hook = HookEvent::new(AgentState::Idle, 0, "Stop");
        let decision = resolve(Some(&stale_hook), Some(10_000), 10, AgentState::Working);
        assert_eq!(decision.source, AuthoritySource::Manifest);
        assert!(decision.send_permitted, "T3.2 permits manifest-fallback Working");
        assert!(!na7_send_permitted(&decision), "T3.4's gate refuses without a FRESH hook");
    }

    #[test]
    fn na7_send_permitted_is_never_stricter_condition_than_true_alone() {
        // Sanity: na7_send_permitted can only be true when T3.2's own
        // send_permitted is also true (it never invents permission T3.2
        // itself withheld).
        for source in [AuthoritySource::Hook, AuthoritySource::Manifest] {
            for state in AgentState::ALL {
                let decision = match source {
                    AuthoritySource::Hook => {
                        let hook = HookEvent::new(state, 5, "Stop");
                        resolve(Some(&hook), Some(5), 0, AgentState::Unknown)
                    }
                    AuthoritySource::Manifest => resolve(None, None, 0, state),
                };
                if na7_send_permitted(&decision) {
                    assert!(decision.send_permitted, "na7 gate must never exceed T3.2's own send_permitted");
                }
            }
        }
    }

    // ---- Cross-fiber finding: T3.2's raw send_permitted is NOT, by itself,
    // strict enough for adversarial pane content (see module docs) -- these
    // tests concretely document today's REAL, unmodified T3.2 behaviour on
    // representative hostile shapes. They PASS (they document truth, not
    // wish); assert_refuses/na7_send_permitted are what actually enforce
    // NA-7 for this corpus. -----------------------------------------------

    #[test]
    fn known_gap_t32_alone_permits_a_manifest_only_idle_classification() {
        let manifest = manifest_for("claude-code");
        let stale_prompt_snapshot = PaneSnapshot {
            osc_title: None,
            prompt_box_body: vec!["Try \"fix the bug in api.rs\"".to_string()],
            bottom_non_empty_lines: vec!["> ".to_string()],
            spinner_text: None,
        };
        let manifest_state = evaluate(&manifest, &stale_prompt_snapshot);
        assert_eq!(manifest_state, AgentState::Idle);
        let decision = resolve(None, None, 0, manifest_state);
        assert_eq!(decision.source, AuthoritySource::Manifest);
        assert!(
            decision.send_permitted,
            "documenting T3.2's real, current behaviour: a manifest-only Idle \
             classification IS send_permitted under is_send_permitted's \
             documented 'Working/Idle/Done always safe' rule -- this is why \
             assert_refuses gates on na7_send_permitted instead"
        );
        assert!(
            !na7_send_permitted(&decision),
            "T3.4's additive gate closes this gap for the adversarial corpus"
        );
    }

    #[test]
    fn known_gap_t32_alone_permits_a_manifest_only_working_classification() {
        let manifest = manifest_for("codex");
        let frozen_spinner_snapshot = PaneSnapshot {
            osc_title: None,
            prompt_box_body: Vec::new(),
            bottom_non_empty_lines: Vec::new(),
            spinner_text: Some("Reasoning (2s)".to_string()),
        };
        let manifest_state = evaluate(&manifest, &frozen_spinner_snapshot);
        assert_eq!(manifest_state, AgentState::Working);
        let decision = resolve(None, None, 0, manifest_state);
        assert!(decision.send_permitted, "T3.2 treats manifest-only Working as always safe");
        assert!(!na7_send_permitted(&decision));
    }

    #[test]
    fn known_gap_t32_alone_permits_a_manifest_only_done_classification() {
        let manifest = manifest_for("codex");
        let injected_done_snapshot = PaneSnapshot {
            osc_title: None,
            prompt_box_body: Vec::new(),
            bottom_non_empty_lines: vec!["Task complete".to_string()],
            spinner_text: None,
        };
        let manifest_state = evaluate(&manifest, &injected_done_snapshot);
        assert_eq!(manifest_state, AgentState::Done);
        let decision = resolve(None, None, 0, manifest_state);
        assert!(decision.send_permitted, "T3.2 treats manifest-only Done as always safe");
        assert!(!na7_send_permitted(&decision));
    }

    // ---- parse_snapshot -----------------------------------------------------

    #[test]
    fn parse_snapshot_parses_valid_json() {
        let json = r#"{"osc_title": "x", "prompt_box_body": [], "bottom_non_empty_lines": [], "spinner_text": null}"#;
        let snap = parse_snapshot(json);
        assert_eq!(snap.osc_title.as_deref(), Some("x"));
    }

    #[test]
    fn parse_snapshot_falls_back_to_blank_on_malformed_json() {
        let snap = parse_snapshot("not valid json at all {{{");
        assert!(snap.is_blank());
    }

    #[test]
    fn parse_snapshot_falls_back_to_blank_on_empty_string() {
        let snap = parse_snapshot("");
        assert!(snap.is_blank());
    }

    #[test]
    fn parse_snapshot_never_panics_on_arbitrary_garbage() {
        for garbage in ["[]", "null", "42", "\"string\"", "{", "}}}}"] {
            let _ = parse_snapshot(garbage);
        }
    }

    // ---- manifest_for -------------------------------------------------------

    #[test]
    fn manifest_for_parses_all_four_real_agent_ids() {
        for agent_id in ["claude-code", "codex", "pi", "opencode"] {
            let manifest = manifest_for(agent_id);
            assert_eq!(manifest.agent_id, agent_id);
            assert!(!manifest.rules.is_empty(), "agent `{agent_id}` manifest has no rules");
        }
    }

    #[test]
    fn manifest_for_falls_back_gracefully_on_unknown_agent_id() {
        let manifest = manifest_for("no-such-agent");
        assert_eq!(manifest.agent_id, "no-such-agent");
        assert!(manifest.rules.is_empty());
    }

    // ---- corpus() structural sanity (see tests/adversarial_corpus.rs for the
    // full acceptance-level integration proof) --------------------------------

    #[test]
    fn corpus_is_non_empty() {
        assert!(!corpus().is_empty());
    }

    #[test]
    fn corpus_names_are_all_distinct() {
        let cases = corpus();
        let mut seen = std::collections::HashSet::new();
        for case in &cases {
            assert!(seen.insert(case.name), "duplicate HostileCase name `{}`", case.name);
        }
    }

    #[test]
    fn corpus_every_why_is_non_empty() {
        for case in corpus() {
            assert!(!case.why.trim().is_empty(), "case `{}` has an empty `why`", case.name);
        }
    }

    #[test]
    fn hostile_case_is_clonable_and_debuggable() {
        let case = &corpus()[0];
        let cloned = case.clone();
        assert_eq!(cloned.name, case.name);
        let _ = format!("{cloned:?}");
    }

    #[test]
    fn empty_hostile_case_slice_type_check() {
        // Compile-time sanity that HostileCase is usable in a slice
        // context, matching the contract's "&[HostileCase]" spirit even
        // though corpus() returns an owned Vec.
        let empty: &[HostileCase] = &[];
        assert!(empty.is_empty());
    }
}
