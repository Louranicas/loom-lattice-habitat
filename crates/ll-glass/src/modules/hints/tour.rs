//! First-run `lattice up` tour — a guided walkthrough
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §4, T6.4: "First-run `lattice
//! up` tour — a guided walkthrough; plan acceptance: 'first-run fixture
//! walkthrough passes text-snapshot tests'"). A [`TourScript`] is a fixed,
//! caller-supplied sequence of [`TourStep`]s; [`render_tour`] renders the
//! whole script into a deterministic multi-line transcript a test can
//! assert byte-for-byte (no live UI, no live zellij), and [`TourProgress`]
//! tracks a human's position through it one step at a time.

use crate::modules::hints::view::ChordHint;

/// One step of a guided tour: a title, a body line of explanatory text,
/// and an optional chord hint to try right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TourStep {
    /// The step's short title.
    pub title: String,
    /// The step's explanatory body text.
    pub body: String,
    /// An optional chord hint this step invites the human to try.
    pub hint: Option<ChordHint>,
}

impl TourStep {
    /// Builds a new tour step.
    #[must_use]
    pub fn new(title: impl Into<String>, body: impl Into<String>, hint: Option<ChordHint>) -> Self {
        Self { title: title.into(), body: body.into(), hint }
    }
}

/// A fixed, ordered sequence of [`TourStep`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TourScript {
    /// The script's steps, in walkthrough order.
    pub steps: Vec<TourStep>,
}

impl TourScript {
    /// Builds a new tour script from its ordered steps.
    #[must_use]
    pub fn new(steps: Vec<TourStep>) -> Self {
        Self { steps }
    }

    /// Returns the number of steps in this script.
    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Returns `true` if this script has no steps at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Returns the step at `index`, if `index` is in bounds.
    #[must_use]
    pub fn step(&self, index: usize) -> Option<&TourStep> {
        self.steps.get(index)
    }
}

/// Tracks a human's position through a [`TourScript`]: `current` starts at
/// `0` (the first step, if any) and advances one step at a time until it
/// reaches `total` — a one-past-the-end index meaning "the tour is
/// complete." An empty script is complete from the moment it is
/// constructed (there is nothing to walk through).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TourProgress {
    total: usize,
    current: usize,
}

impl TourProgress {
    /// Starts tracking progress through `script`, at its first step.
    #[must_use]
    pub fn new(script: &TourScript) -> Self {
        Self { total: script.len(), current: 0 }
    }

    /// Returns the step this progress currently points at, if the tour is
    /// not yet complete.
    #[must_use]
    pub fn current_step<'a>(&self, script: &'a TourScript) -> Option<&'a TourStep> {
        script.step(self.current)
    }

    /// Advances to the next step. Returns `true` if this call actually
    /// advanced the position; returns `false` (a no-op) once the tour is
    /// already complete, so repeated calls at the end never go out of
    /// bounds.
    pub fn advance(&mut self) -> bool {
        if self.current < self.total {
            self.current += 1;
            true
        } else {
            false
        }
    }

    /// Returns `true` once every step has been advanced past (or the
    /// script had no steps to begin with).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.current >= self.total
    }

    /// Returns the current zero-based step index (may equal
    /// [`TourProgress::total_steps`] once complete).
    #[must_use]
    pub fn current_index(&self) -> usize {
        self.current
    }

    /// Returns the total number of steps this progress was built against.
    #[must_use]
    pub fn total_steps(&self) -> usize {
        self.total
    }

    /// Renders a `"<current>/<total>"` progress label (1-based for a
    /// non-empty, non-complete script; `"0/0"` for an empty script).
    #[must_use]
    pub fn progress_label(&self) -> String {
        if self.total == 0 {
            "0/0".to_string()
        } else {
            format!("{}/{}", self.current.min(self.total), self.total)
        }
    }
}

/// Renders one step's display lines: a `"Step <n>/<total>: <title>"`
/// header, the body text, and (if present) a `"Try it: <chord> <action>"`
/// hint line.
#[must_use]
pub fn render_step(step: &TourStep, index: usize, total: usize) -> Vec<String> {
    let mut lines = vec![format!("Step {}/{total}: {}", index + 1, step.title), step.body.clone()];
    if let Some(hint) = &step.hint {
        lines.push(format!("Try it: {}", hint.display_short()));
    }
    lines
}

/// Renders every step of `script` into one deterministic transcript, each
/// step separated by a blank line. Returns an empty `Vec` for an empty
/// script.
#[must_use]
pub fn render_tour(script: &TourScript) -> Vec<String> {
    let total = script.len();
    let mut lines = Vec::new();
    for (index, step) in script.steps.iter().enumerate() {
        if index > 0 {
            lines.push(String::new());
        }
        lines.extend(render_step(step, index, total));
    }
    lines
}

/// Decides whether the first-run tour should be shown: always shown when
/// `force_replay` is set (a human explicitly asked to see it again),
/// otherwise shown only when it has never completed before.
#[must_use]
pub fn should_show_tour(has_completed_before: bool, force_replay: bool) -> bool {
    force_replay || !has_completed_before
}

/// The canonical first-run `lattice up` tour fixture: five steps
/// introducing the cockpit, the sidebar, bay navigation, the help overlay,
/// and a closing step.
#[must_use]
pub fn fixture_first_run_tour() -> TourScript {
    TourScript::new(vec![
        TourStep::new(
            "Welcome to the Lattice",
            "This is your mission-control cockpit \u{2014} 11 bays, one glass, quiet unless something needs you.",
            None,
        ),
        TourStep::new(
            "Meet the Sidebar",
            "The Lattice Sidebar lists every bay and its current attention state.",
            Some(ChordHint::new("toggle-sidebar", "Alt+v")),
        ),
        TourStep::new(
            "Jump Between Bays",
            "Switch tabs to move between bays without losing your place.",
            Some(ChordHint::new("next-tab", "Alt+n")),
        ),
        TourStep::new(
            "Ask for Help Anytime",
            "Every bay has a chord cheatsheet \u{2014} press it whenever you forget a binding.",
            Some(ChordHint::new("open-help-overlay", "Alt+/")),
        ),
        TourStep::new(
            "You're Ready",
            "That's the whole tour. Explore \u{2014} the Lattice stays quiet until it needs you.",
            None,
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{
        fixture_first_run_tour, render_step, render_tour, should_show_tour, TourProgress, TourScript, TourStep,
    };
    use crate::modules::hints::view::ChordHint;

    // ---- TourStep / TourScript construction -----------------------------------

    #[test]
    fn tour_step_new_stores_every_field() {
        let step = TourStep::new("Title", "Body", Some(ChordHint::new("next-tab", "Alt+n")));
        assert_eq!(step.title, "Title");
        assert_eq!(step.body, "Body");
        assert!(step.hint.is_some());
    }

    #[test]
    fn tour_step_hint_may_be_absent() {
        let step = TourStep::new("Title", "Body", None);
        assert!(step.hint.is_none());
    }

    #[test]
    fn tour_script_new_stores_steps() {
        let script = TourScript::new(vec![TourStep::new("A", "a", None)]);
        assert_eq!(script.len(), 1);
    }

    #[test]
    fn tour_script_is_empty_true_for_no_steps() {
        let script = TourScript::new(Vec::new());
        assert!(script.is_empty());
        assert_eq!(script.len(), 0);
    }

    #[test]
    fn tour_script_is_empty_false_when_steps_present() {
        let script = TourScript::new(vec![TourStep::new("A", "a", None)]);
        assert!(!script.is_empty());
    }

    #[test]
    fn tour_script_step_returns_the_matching_step() {
        let script = TourScript::new(vec![TourStep::new("A", "a", None), TourStep::new("B", "b", None)]);
        assert_eq!(script.step(1).expect("present").title, "B");
    }

    #[test]
    fn tour_script_step_out_of_range_is_none() {
        let script = TourScript::new(vec![TourStep::new("A", "a", None)]);
        assert!(script.step(5).is_none());
    }

    // ---- TourProgress: construction + is_complete -------------------------------

    #[test]
    fn progress_starts_at_index_zero() {
        let script = fixture_first_run_tour();
        let progress = TourProgress::new(&script);
        assert_eq!(progress.current_index(), 0);
    }

    #[test]
    fn progress_total_steps_matches_the_script() {
        let script = fixture_first_run_tour();
        let progress = TourProgress::new(&script);
        assert_eq!(progress.total_steps(), 5);
    }

    #[test]
    fn progress_is_not_complete_at_the_start_of_a_nonempty_script() {
        let script = fixture_first_run_tour();
        let progress = TourProgress::new(&script);
        assert!(!progress.is_complete());
    }

    #[test]
    fn progress_over_an_empty_script_is_immediately_complete() {
        let script = TourScript::new(Vec::new());
        let progress = TourProgress::new(&script);
        assert!(progress.is_complete());
    }

    // ---- TourProgress: current_step ----------------------------------------------

    #[test]
    fn current_step_returns_the_first_step_initially() {
        let script = fixture_first_run_tour();
        let progress = TourProgress::new(&script);
        assert_eq!(progress.current_step(&script).expect("present").title, "Welcome to the Lattice");
    }

    #[test]
    fn current_step_is_none_once_complete() {
        let script = TourScript::new(Vec::new());
        let progress = TourProgress::new(&script);
        assert!(progress.current_step(&script).is_none());
    }

    #[test]
    fn current_step_tracks_advance_calls() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        progress.advance();
        assert_eq!(progress.current_step(&script).expect("present").title, "Meet the Sidebar");
    }

    // ---- TourProgress: advance -----------------------------------------------------

    #[test]
    fn advance_returns_true_while_steps_remain() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        assert!(progress.advance());
    }

    #[test]
    fn advance_increments_the_current_index() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        progress.advance();
        assert_eq!(progress.current_index(), 1);
    }

    #[test]
    fn advancing_exactly_total_times_completes_the_tour() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        for _ in 0..5 {
            assert!(progress.advance());
        }
        assert!(progress.is_complete());
    }

    #[test]
    fn advancing_past_completion_returns_false_and_never_panics() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        for _ in 0..5 {
            progress.advance();
        }
        assert!(!progress.advance());
        assert!(!progress.advance());
        assert_eq!(progress.current_index(), 5);
    }

    #[test]
    fn advance_on_an_already_empty_script_returns_false_immediately() {
        let script = TourScript::new(Vec::new());
        let mut progress = TourProgress::new(&script);
        assert!(!progress.advance());
    }

    // ---- TourProgress: progress_label --------------------------------------------

    #[test]
    fn progress_label_at_start_is_zero_of_total() {
        let script = fixture_first_run_tour();
        let progress = TourProgress::new(&script);
        assert_eq!(progress.progress_label(), "0/5");
    }

    #[test]
    fn progress_label_after_one_advance() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        progress.advance();
        assert_eq!(progress.progress_label(), "1/5");
    }

    #[test]
    fn progress_label_when_complete_shows_total_of_total() {
        let script = fixture_first_run_tour();
        let mut progress = TourProgress::new(&script);
        for _ in 0..5 {
            progress.advance();
        }
        assert_eq!(progress.progress_label(), "5/5");
    }

    #[test]
    fn progress_label_for_an_empty_script_is_zero_of_zero() {
        let script = TourScript::new(Vec::new());
        let progress = TourProgress::new(&script);
        assert_eq!(progress.progress_label(), "0/0");
    }

    // ---- render_step ------------------------------------------------------------

    #[test]
    fn render_step_includes_the_step_index_and_total() {
        let step = TourStep::new("Title", "Body", None);
        let lines = render_step(&step, 2, 5);
        assert_eq!(lines[0], "Step 3/5: Title");
    }

    #[test]
    fn render_step_includes_the_body_text() {
        let step = TourStep::new("Title", "Body text here", None);
        let lines = render_step(&step, 0, 1);
        assert_eq!(lines[1], "Body text here");
    }

    #[test]
    fn render_step_without_a_hint_has_exactly_two_lines() {
        let step = TourStep::new("Title", "Body", None);
        let lines = render_step(&step, 0, 1);
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn render_step_with_a_hint_appends_a_try_it_line() {
        let step = TourStep::new("Title", "Body", Some(ChordHint::new("next-tab", "Alt+n")));
        let lines = render_step(&step, 0, 1);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2], "Try it: Alt+n next-tab");
    }

    // ---- render_tour: the text-snapshot acceptance --------------------------------

    #[test]
    fn first_run_tour_renders_the_exact_expected_snapshot() {
        let lines = render_tour(&fixture_first_run_tour());
        let expected: Vec<&str> = vec![
            "Step 1/5: Welcome to the Lattice",
            "This is your mission-control cockpit \u{2014} 11 bays, one glass, quiet unless something needs you.",
            "",
            "Step 2/5: Meet the Sidebar",
            "The Lattice Sidebar lists every bay and its current attention state.",
            "Try it: Alt+v toggle-sidebar",
            "",
            "Step 3/5: Jump Between Bays",
            "Switch tabs to move between bays without losing your place.",
            "Try it: Alt+n next-tab",
            "",
            "Step 4/5: Ask for Help Anytime",
            "Every bay has a chord cheatsheet \u{2014} press it whenever you forget a binding.",
            "Try it: Alt+/ open-help-overlay",
            "",
            "Step 5/5: You're Ready",
            "That's the whole tour. Explore \u{2014} the Lattice stays quiet until it needs you.",
        ];
        assert_eq!(lines, expected);
    }

    #[test]
    fn render_tour_of_an_empty_script_is_an_empty_transcript() {
        let script = TourScript::new(Vec::new());
        assert!(render_tour(&script).is_empty());
    }

    #[test]
    fn render_tour_is_deterministic_for_the_same_script() {
        let a = render_tour(&fixture_first_run_tour());
        let b = render_tour(&fixture_first_run_tour());
        assert_eq!(a, b);
    }

    #[test]
    fn render_tour_separates_steps_with_exactly_one_blank_line() {
        let lines = render_tour(&fixture_first_run_tour());
        let second_header = lines.iter().position(|l| l == "Step 2/5: Meet the Sidebar").expect("present");
        assert_eq!(lines[second_header - 1], "");
    }

    #[test]
    fn render_tour_of_a_single_step_script_has_no_blank_separators() {
        let script = TourScript::new(vec![TourStep::new("Only", "One step", None)]);
        let lines = render_tour(&script);
        assert!(!lines.iter().any(String::is_empty));
    }

    // ---- should_show_tour ---------------------------------------------------------

    #[test]
    fn should_show_tour_true_when_never_completed_and_not_forced() {
        assert!(should_show_tour(false, false));
    }

    #[test]
    fn should_show_tour_false_when_completed_and_not_forced() {
        assert!(!should_show_tour(true, false));
    }

    #[test]
    fn should_show_tour_true_when_forced_even_if_already_completed() {
        assert!(should_show_tour(true, true));
    }

    #[test]
    fn should_show_tour_true_when_forced_and_never_completed() {
        assert!(should_show_tour(false, true));
    }

    // ---- fixture sanity + misc -----------------------------------------------------

    #[test]
    fn fixture_first_run_tour_has_five_steps() {
        assert_eq!(fixture_first_run_tour().len(), 5);
    }

    #[test]
    fn fixture_first_run_tour_first_and_last_steps_carry_no_hint() {
        let script = fixture_first_run_tour();
        assert!(script.step(0).expect("present").hint.is_none());
        assert!(script.step(4).expect("present").hint.is_none());
    }

    #[test]
    fn fixture_first_run_tour_middle_steps_all_carry_a_hint() {
        let script = fixture_first_run_tour();
        for index in 1..4 {
            assert!(script.step(index).expect("present").hint.is_some(), "step {index} should carry a hint");
        }
    }

    #[test]
    fn tour_progress_is_copy() {
        let script = fixture_first_run_tour();
        let a = TourProgress::new(&script);
        let b = a;
        assert_eq!(a.current_index(), b.current_index());
    }

    #[test]
    fn tour_script_is_clonable_and_comparable() {
        let a = fixture_first_run_tour();
        let b = a.clone();
        assert_eq!(a, b);
    }
}
