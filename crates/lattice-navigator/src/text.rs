//! Pure text formatting of the Sidebar rail's rendered lines for the
//! plugin's `render()` callback — kept separate from `src/main.rs` so this
//! logic is exercised on the host without any `zellij-tile` dependency at
//! all (`glass-spine::text` precedent: "put render/protocol logic in
//! testable non-wasm-gated modules").
//!
//! This crate renders plain glyphs, not ANSI color — the crate-DAG law
//! (`DESIGN_P0.md` §1) keeps `ll-navigator`/`lattice-navigator` off
//! `ll-glass`, so there is no `Color` grammar to paint with here. This is a
//! deliberate, documented design choice (`DESIGN_P1.md` §7 precedent for
//! flagging open naming/shape choices): the framework §7 mock itself is
//! glyph-based (⛔✋◐▶✓?, `●`), not color-coded prose.

use ll_navigator::chips::{chip_row_text, filter_looms, FilterChip};
use ll_navigator::drill::{clamp_cursor, total_row_count};
use ll_navigator::sections::{BaysSection, LoomsSection};
use ll_navigator::topic::WireTopicState;

/// Renders the full Sidebar rail as display-ready lines: the BAYS section
/// header + rows, a blank separator, the LOOMS section header + `chip`-
/// filtered rows, and a trailing degradation banner when one applies
/// (`TAB_TOPOLOGY_AND_GLASS.md` §7: `"Daemon down | All values grey +
/// ⟨stale Ns⟩"`; the honest textual equivalent, since this crate has no
/// color grammar to paint grey with).
///
/// Banner precedence: a `Some` `stale_seconds` (locally-derived staleness —
/// the *absence* of frames, the stronger signal) always wins; otherwise a
/// non-[`WireTopicState::Live`] `reported_state` from the last accepted
/// frame renders its own banner. A fresh frame can itself *report*
/// degradation — the producer saying "I am delivering, but my subject is
/// degraded/unreachable" — and dropping that report on the floor would
/// leave the rail looking healthy against the daemon's own word.
///
/// `cursor` is clamped internally via [`ll_navigator::drill::clamp_cursor`]
/// against the combined BAYS-then-filtered-LOOMS row count, then used to
/// mark the currently-selected row with a `"> "` prefix (every other row
/// gets `"  "` so columns stay aligned).
#[must_use]
pub fn render_navigator_lines(
    bays: &BaysSection,
    looms: &LoomsSection,
    chip: FilterChip,
    cursor: usize,
    stale_seconds: Option<u64>,
    reported_state: Option<WireTopicState>,
) -> Vec<String> {
    let clamped_cursor = clamp_cursor(cursor, total_row_count(bays, looms, chip));
    let mut lines = Vec::new();
    lines.push(format!("▾ {}", bays.header_text()));

    let mut row_index = 0usize;
    for row in &bays.rows {
        let marker = cursor_marker(row_index, clamped_cursor);
        let badge = row.attention_badge().map(|b| format!(" {b}")).unwrap_or_default();
        let current_flag = if row.is_current { " *" } else { "" };
        lines.push(format!("{marker}{} {}{badge}{current_flag}", row.rollup.glyph(), row.name));
        if !row.context_line.is_empty() {
            lines.push(format!("     {}", row.context_line));
        }
        row_index += 1;
    }

    lines.push(String::new());
    lines.push(format!("▾ {}  {}", looms.header_text(), chip_row_text(chip)));

    for row in filter_looms(looms, chip) {
        let marker = cursor_marker(row_index, clamped_cursor);
        lines.push(format!("{marker}{}", row.display_line()));
        row_index += 1;
    }

    if let Some(seconds) = stale_seconds {
        lines.push(format!("⟨stale {seconds}s⟩"));
    } else {
        match reported_state {
            None | Some(WireTopicState::Live) => {}
            Some(WireTopicState::Degraded) => lines.push("⟨topic degraded⟩".to_owned()),
            Some(WireTopicState::Down) => lines.push("⟨topic down⟩".to_owned()),
            Some(WireTopicState::Stale) => lines.push("⟨topic stale⟩".to_owned()),
        }
    }

    lines
}

/// Returns the two-character cursor-position marker for `row_index`.
fn cursor_marker(row_index: usize, cursor: usize) -> &'static str {
    if row_index == cursor {
        "> "
    } else {
        "  "
    }
}

/// Truncates `text` to at most `width` Unicode scalar values (never by byte
/// index — a multi-byte glyph such as `⛔`/`◐`/`⟨stale⟩` must never be
/// split mid-codepoint), returning it unchanged if it already fits. A
/// `width` of `0` is clamped up to `1` so a pathologically narrow pane
/// still receives non-empty output (`glass-spine::text` precedent).
#[must_use]
pub fn truncate_to_width(text: &str, width: usize) -> String {
    let clamped = width.max(1);
    if text.chars().count() <= clamped {
        text.to_owned()
    } else {
        text.chars().take(clamped).collect()
    }
}

#[cfg(test)]
mod sidebar_tests {
    use super::render_navigator_lines;
    use ll_navigator::chips::FilterChip;
    use ll_navigator::sections::{
        AttentionClass, AttentionCounts, BayPosition, BayRow, BaysSection, LoomRow, LoomsSection,
    };
    use ll_core::{BayId, LoomId};

    fn pos(n: u8) -> BayPosition {
        BayPosition::new(n).expect("valid position fixture")
    }

    fn bay_row(name: &str, position: u8, rollup: AttentionClass, counts: AttentionCounts, current: bool, context: &str) -> BayRow {
        BayRow::new(BayId::new(name).expect("valid bay id fixture"), pos(position), name, rollup, context, counts, current)
    }

    fn loom_row(name: &str, state: AttentionClass, actuator: &str) -> LoomRow {
        LoomRow::new(LoomId::new(name).expect("valid loom id fixture"), name, state, actuator, Some(pos(1)))
    }

    #[test]
    fn empty_sections_render_just_the_two_headers_and_a_blank_line() {
        let lines = render_navigator_lines(&BaysSection::default(), &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert_eq!(lines[0], "▾ BAYS 0");
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "▾ LOOMS 0  [all]|⛔|✋|◐|▶");
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn bay_row_without_context_line_renders_a_single_line() {
        let bays = BaysSection::new(vec![bay_row("orchestrator", 1, AttentionClass::Idle, AttentionCounts::default(), false, "")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(lines.iter().any(|l| l.contains("✓ orchestrator")));
        assert!(!lines.iter().any(|l| l.starts_with("     ")));
    }

    #[test]
    fn bay_row_with_context_line_renders_an_indented_second_line() {
        let bays = BaysSection::new(vec![bay_row("workspace-1", 3, AttentionClass::Idle, AttentionCounts::default(), false, "main ·2±")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(lines.iter().any(|l| l == "     main ·2±"));
    }

    #[test]
    fn bay_row_attention_badge_appears_in_its_line() {
        let counts = AttentionCounts { blocked: 1, ..AttentionCounts::default() };
        let bays = BaysSection::new(vec![bay_row("fleet-alpha", 5, AttentionClass::Blocked, counts, false, "")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(lines.iter().any(|l| l.contains("⛔ fleet-alpha ⛔1")));
    }

    #[test]
    fn current_bay_row_carries_the_asterisk_flag() {
        let bays = BaysSection::new(vec![bay_row("orchestrator", 1, AttentionClass::Idle, AttentionCounts::default(), true, "")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(lines.iter().any(|l| l.ends_with(" *")));
    }

    #[test]
    fn non_current_bay_row_has_no_asterisk_flag() {
        let bays = BaysSection::new(vec![bay_row("orchestrator", 1, AttentionClass::Idle, AttentionCounts::default(), false, "")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(!lines.iter().any(|l| l.ends_with(" *")));
    }

    #[test]
    fn loom_rows_render_their_display_line() {
        let looms = LoomsSection::new(vec![loom_row("llm-proxy", AttentionClass::Blocked, "claude")]);
        let lines = render_navigator_lines(&BaysSection::default(), &looms, FilterChip::All, 0, None, None);
        assert!(lines.iter().any(|l| l.contains("⛔ llm-proxy  blocked·claude")));
    }

    #[test]
    fn loom_rows_respect_the_active_filter_chip() {
        let looms = LoomsSection::new(vec![
            loom_row("blocked-one", AttentionClass::Blocked, "claude"),
            loom_row("working-one", AttentionClass::Working, "codex"),
        ]);
        let lines = render_navigator_lines(&BaysSection::default(), &looms, FilterChip::Blocked, 0, None, None);
        assert!(lines.iter().any(|l| l.contains("blocked-one")));
        assert!(!lines.iter().any(|l| l.contains("working-one")));
    }

    #[test]
    fn cursor_zero_marks_the_first_bay_row() {
        let bays = BaysSection::new(vec![
            bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false, ""),
            bay_row("b", 2, AttentionClass::Idle, AttentionCounts::default(), false, ""),
        ]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(lines[1].starts_with("> "));
        assert!(lines[2].starts_with("  "));
    }

    #[test]
    fn cursor_past_bays_marks_a_loom_row() {
        let bays = BaysSection::new(vec![bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false, "")]);
        let looms = LoomsSection::new(vec![loom_row("x", AttentionClass::Working, "claude")]);
        let lines = render_navigator_lines(&bays, &looms, FilterChip::All, 1, None, None);
        let loom_line = lines.iter().find(|l| l.contains('x')).expect("present");
        assert!(loom_line.starts_with("> "));
    }

    #[test]
    fn out_of_range_cursor_clamps_to_the_last_row_without_panicking() {
        let bays = BaysSection::new(vec![bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false, "")]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 999, None, None);
        assert!(lines[1].starts_with("> "));
    }

    #[test]
    fn stale_seconds_none_omits_the_stale_banner() {
        let lines = render_navigator_lines(&BaysSection::default(), &LoomsSection::default(), FilterChip::All, 0, None, None);
        assert!(!lines.iter().any(|l| l.contains("stale")));
    }

    #[test]
    fn stale_seconds_some_appends_the_stale_banner_as_the_last_line() {
        let lines = render_navigator_lines(&BaysSection::default(), &LoomsSection::default(), FilterChip::All, 0, Some(42), None);
        assert_eq!(lines.last(), Some(&"⟨stale 42s⟩".to_owned()));
    }

    #[test]
    fn chip_row_text_reflects_the_active_chip() {
        let lines = render_navigator_lines(&BaysSection::default(), &LoomsSection::default(), FilterChip::DoneUnseen, 0, None, None);
        assert!(lines[2].contains("[◐]"));
    }

    // ── LLBUG-029: a reported topic state must not be silently dropped ──

    #[test]
    fn reported_live_state_renders_no_banner() {
        use ll_navigator::topic::WireTopicState;
        let lines = render_navigator_lines(
            &BaysSection::default(),
            &LoomsSection::default(),
            FilterChip::All,
            0,
            None,
            Some(WireTopicState::Live),
        );
        assert!(!lines.iter().any(|l| l.contains('⟨')));
    }

    #[test]
    fn reported_degraded_state_appends_its_banner_as_the_last_line() {
        use ll_navigator::topic::WireTopicState;
        let lines = render_navigator_lines(
            &BaysSection::default(),
            &LoomsSection::default(),
            FilterChip::All,
            0,
            None,
            Some(WireTopicState::Degraded),
        );
        assert_eq!(lines.last(), Some(&"⟨topic degraded⟩".to_owned()));
    }

    #[test]
    fn reported_down_state_appends_its_banner_as_the_last_line() {
        use ll_navigator::topic::WireTopicState;
        let lines = render_navigator_lines(
            &BaysSection::default(),
            &LoomsSection::default(),
            FilterChip::All,
            0,
            None,
            Some(WireTopicState::Down),
        );
        assert_eq!(lines.last(), Some(&"⟨topic down⟩".to_owned()));
    }

    #[test]
    fn reported_stale_state_appends_its_banner_as_the_last_line() {
        use ll_navigator::topic::WireTopicState;
        let lines = render_navigator_lines(
            &BaysSection::default(),
            &LoomsSection::default(),
            FilterChip::All,
            0,
            None,
            Some(WireTopicState::Stale),
        );
        assert_eq!(lines.last(), Some(&"⟨topic stale⟩".to_owned()));
    }

    #[test]
    fn local_staleness_banner_takes_precedence_over_a_reported_state() {
        use ll_navigator::topic::WireTopicState;
        // The absence of frames is the stronger signal: once the local
        // staleness clock fires, the (old) frame's self-reported state is
        // no longer trustworthy and only the stale banner renders.
        let lines = render_navigator_lines(
            &BaysSection::default(),
            &LoomsSection::default(),
            FilterChip::All,
            0,
            Some(9),
            Some(WireTopicState::Degraded),
        );
        assert_eq!(lines.last(), Some(&"⟨stale 9s⟩".to_owned()));
        assert!(!lines.iter().any(|l| l.contains("topic degraded")));
    }

    #[test]
    fn multiple_bay_rows_preserve_their_input_order() {
        let bays = BaysSection::new(vec![
            bay_row("first", 1, AttentionClass::Idle, AttentionCounts::default(), false, ""),
            bay_row("second", 2, AttentionClass::Idle, AttentionCounts::default(), false, ""),
        ]);
        let lines = render_navigator_lines(&bays, &LoomsSection::default(), FilterChip::All, 0, None, None);
        let first_pos = lines.iter().position(|l| l.contains("first")).expect("present");
        let second_pos = lines.iter().position(|l| l.contains("second")).expect("present");
        assert!(first_pos < second_pos);
    }

    #[test]
    fn quiet_healthy_frame_never_contains_an_attention_glyph_in_a_data_row() {
        // The LOOMS header's chip row is chrome (it always spells out
        // all|⛔|✋|◐|▶ regardless of data), so this checks the BAYS/LOOMS
        // *data* rows specifically, not the whole rendered output.
        let bays = BaysSection::new(vec![bay_row("a", 1, AttentionClass::Working, AttentionCounts::default(), false, "")]);
        let looms = LoomsSection::new(vec![loom_row("x", AttentionClass::Idle, "claude")]);
        let lines = render_navigator_lines(&bays, &looms, FilterChip::All, 0, None, None);
        let bay_row_line = lines.iter().find(|l| l.contains('a')).expect("bay row present");
        let loom_row_line = lines.iter().find(|l| l.contains('x')).expect("loom row present");
        assert!(!bay_row_line.contains('⛔'));
        assert!(!bay_row_line.contains('✋'));
        assert!(!loom_row_line.contains('⛔'));
        assert!(!loom_row_line.contains('✋'));
    }

    // ---- truncate_to_width ----

    #[test]
    fn truncate_to_width_leaves_short_text_unchanged() {
        assert_eq!(super::truncate_to_width("hello", 10), "hello");
    }

    #[test]
    fn truncate_to_width_cuts_long_text_down_to_width() {
        assert_eq!(super::truncate_to_width("hello world", 5), "hello");
    }

    #[test]
    fn truncate_to_width_at_exact_boundary_is_unchanged() {
        assert_eq!(super::truncate_to_width("hello", 5), "hello");
    }

    #[test]
    fn truncate_to_width_zero_clamps_to_one_character() {
        assert_eq!(super::truncate_to_width("hello", 0), "h");
    }

    #[test]
    fn truncate_never_splits_a_multi_byte_glyph() {
        let text = "⛔ llm-proxy  blocked·claude";
        let truncated = super::truncate_to_width(text, 3);
        assert_eq!(truncated.chars().count(), 3);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn truncate_to_width_empty_string_stays_empty() {
        assert_eq!(super::truncate_to_width("", 10), "");
    }
}
