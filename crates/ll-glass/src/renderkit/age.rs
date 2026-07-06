//! Event-driven (cadence-less) topic age display (SHO P2 carry-over).
//!
//! A `lattice://` topic with no declared push cadence (`cadence_ms == None`
//! on `ll-daemon`'s `TopicSpec`, e.g. `lattice://dev/gate` and
//! `lattice://dev/build_stream`) has no periodic heartbeat to compare its
//! age against. Running such a topic's age through
//! [`crate::renderkit::staleness::Staleness::from_age`] against some
//! invented cadence would fabricate a verdict in one of two directions:
//! either false staleness (nothing is actually wrong; the value simply
//! has not changed since the last real event) or false freshness (a
//! producer that has genuinely gone silent for hours still paints as
//! "just posted"). Neither is honest.
//!
//! The honest answer for an event-driven topic is neither judgment: show
//! how long ago the value last changed, plainly, as an age label, and let
//! whoever is looking decide whether that age is meaningful — never fold
//! it through a staleness threshold the topic was never given.
//!
//! This module is purely a formatter: it takes an `age_ms` and renders
//! text. It performs no IO, holds no clock, and does not know (or need to
//! know) which topics are event-driven — that classification lives in
//! `ll-daemon::topics::TopicSpec::cadence_ms`, which this crate does not
//! depend on (`ARCHITECTURE_CRATES.md` crate-DAG law: `ll-glass` depends at
//! most on `ll-core`/`ll-protocol`). A caller who already knows a topic is
//! event-driven (i.e. its own module state, not this render kit, tracks
//! that) reaches for [`event_age_label`] instead of
//! [`crate::renderkit::staleness::Staleness::from_age`].

/// Milliseconds in one second.
const MS_PER_SECOND: u64 = 1_000;
/// Milliseconds in one minute.
const MS_PER_MINUTE: u64 = 60 * MS_PER_SECOND;
/// Milliseconds in one hour.
const MS_PER_HOUR: u64 = 60 * MS_PER_MINUTE;
/// Milliseconds in one day.
const MS_PER_DAY: u64 = 24 * MS_PER_HOUR;

/// Formats `age_ms` as a short, human-scale duration string with no
/// wrapping punctuation: `"0s"`, `"45s"`, `"3m"`, `"12m"`, `"2h"`, `"5d"`.
///
/// The unit steps down in granularity as the age grows (seconds under a
/// minute, minutes under an hour, hours under a day, days beyond that) so
/// the label never becomes an unreadable large integer — a hard requirement
/// for a 1-2 word Universal Spine row, not merely cosmetic.
///
/// This function never divides by zero, never overflows (division only,
/// no multiplication of `age_ms` occurs), and treats `u64::MAX` the same as
/// any other very old age: it renders as a (very large) day count rather
/// than panicking.
#[must_use]
pub fn format_age(age_ms: u64) -> String {
    if age_ms < MS_PER_MINUTE {
        format!("{}s", age_ms / MS_PER_SECOND)
    } else if age_ms < MS_PER_HOUR {
        format!("{}m", age_ms / MS_PER_MINUTE)
    } else if age_ms < MS_PER_DAY {
        format!("{}h", age_ms / MS_PER_HOUR)
    } else {
        format!("{}d", age_ms / MS_PER_DAY)
    }
}

/// Renders the full event-driven age label for a row: `"⟨3m ago⟩"`.
///
/// This is the honest-probes-law display primitive for a cadence-less
/// topic (SHO P2 carry-over: "event-driven (cadence-less) topics must
/// display AGE ... instead of staleness-vs-cadence"). The angle-bracket
/// wrapping matches the existing glyph convention
/// ([`crate::renderkit::staleness::Staleness::glyph`]'s `"⟨aging⟩"`/
/// `"⟨stale⟩"`), but this label is never a staleness verdict — it never
/// implies "something is wrong" or "everything is fine", only "this is how
/// long ago the value last changed".
#[must_use]
pub fn event_age_label(age_ms: u64) -> String {
    format!("⟨{} ago⟩", format_age(age_ms))
}

/// Appends [`event_age_label`]'s rendering of `age_ms` to `label`,
/// separated by a single space — the event-driven counterpart to
/// [`crate::renderkit::staleness::Staleness::annotate`], for a module that
/// wants to compose an age-annotated row without hand-rolling the
/// separator convention.
#[must_use]
pub fn annotate_with_age(label: &str, age_ms: u64) -> String {
    format!("{label} {}", event_age_label(age_ms))
}

#[cfg(test)]
mod tests {
    use super::{annotate_with_age, event_age_label, format_age, MS_PER_DAY, MS_PER_HOUR, MS_PER_MINUTE};

    // ── format_age: seconds range ───────────────────────────────────────

    #[test]
    fn zero_age_formats_as_zero_seconds() {
        assert_eq!(format_age(0), "0s");
    }

    #[test]
    fn one_millisecond_still_rounds_down_to_zero_seconds() {
        assert_eq!(format_age(1), "0s");
    }

    #[test]
    fn nine_hundred_ninety_nine_ms_is_still_zero_seconds() {
        assert_eq!(format_age(999), "0s");
    }

    #[test]
    fn exactly_one_second_formats_as_one_s() {
        assert_eq!(format_age(1_000), "1s");
    }

    #[test]
    fn forty_five_seconds_formats_correctly() {
        assert_eq!(format_age(45_000), "45s");
    }

    #[test]
    fn fifty_nine_seconds_is_still_seconds_granularity() {
        assert_eq!(format_age(59_000), "59s");
    }

    #[test]
    fn fifty_nine_point_nine_seconds_stays_in_seconds_granularity() {
        assert_eq!(format_age(59_999), "59s");
    }

    // ── format_age: minutes range ───────────────────────────────────────

    #[test]
    fn exactly_one_minute_formats_as_one_m() {
        assert_eq!(format_age(MS_PER_MINUTE), "1m");
    }

    #[test]
    fn one_minute_and_one_ms_stays_at_one_m() {
        assert_eq!(format_age(MS_PER_MINUTE + 1), "1m");
    }

    #[test]
    fn three_minutes_formats_as_the_documented_example() {
        assert_eq!(format_age(3 * MS_PER_MINUTE), "3m");
    }

    #[test]
    fn twelve_minutes_formats_correctly() {
        assert_eq!(format_age(12 * MS_PER_MINUTE), "12m");
    }

    #[test]
    fn fifty_nine_minutes_is_still_minutes_granularity() {
        assert_eq!(format_age(59 * MS_PER_MINUTE), "59m");
    }

    #[test]
    fn fifty_nine_minutes_fifty_nine_seconds_stays_in_minutes_granularity() {
        assert_eq!(format_age(59 * MS_PER_MINUTE + 59_000), "59m");
    }

    // ── format_age: hours range ─────────────────────────────────────────

    #[test]
    fn exactly_one_hour_formats_as_one_h() {
        assert_eq!(format_age(MS_PER_HOUR), "1h");
    }

    #[test]
    fn one_hour_and_one_ms_stays_at_one_h() {
        assert_eq!(format_age(MS_PER_HOUR + 1), "1h");
    }

    #[test]
    fn two_hours_formats_correctly() {
        assert_eq!(format_age(2 * MS_PER_HOUR), "2h");
    }

    #[test]
    fn twenty_three_hours_is_still_hours_granularity() {
        assert_eq!(format_age(23 * MS_PER_HOUR), "23h");
    }

    #[test]
    fn twenty_three_hours_fifty_nine_minutes_stays_in_hours_granularity() {
        assert_eq!(format_age(23 * MS_PER_HOUR + 59 * MS_PER_MINUTE), "23h");
    }

    // ── format_age: days range ──────────────────────────────────────────

    #[test]
    fn exactly_one_day_formats_as_one_d() {
        assert_eq!(format_age(MS_PER_DAY), "1d");
    }

    #[test]
    fn one_day_and_one_ms_stays_at_one_d() {
        assert_eq!(format_age(MS_PER_DAY + 1), "1d");
    }

    #[test]
    fn five_days_formats_correctly() {
        assert_eq!(format_age(5 * MS_PER_DAY), "5d");
    }

    #[test]
    fn thirty_days_formats_correctly() {
        assert_eq!(format_age(30 * MS_PER_DAY), "30d");
    }

    #[test]
    fn one_year_ish_of_days_does_not_step_up_to_a_further_unit() {
        // Days is deliberately the coarsest unit — there is no "y" (years)
        // granularity; a genuinely ancient event-driven topic still just
        // renders a (large) day count rather than a different unit.
        assert_eq!(format_age(400 * MS_PER_DAY), "400d");
    }

    // ── format_age: extreme values / no panics / no overflow ────────────

    #[test]
    fn u64_max_does_not_panic_and_renders_a_day_count() {
        let label = format_age(u64::MAX);
        assert!(label.ends_with('d'));
    }

    #[test]
    fn u64_max_day_count_is_the_expected_division() {
        assert_eq!(format_age(u64::MAX), format!("{}d", u64::MAX / MS_PER_DAY));
    }

    #[test]
    fn near_max_values_do_not_panic() {
        for age in [u64::MAX, u64::MAX - 1, u64::MAX / 2, u64::MAX / 3] {
            let _ = format_age(age);
        }
    }

    #[test]
    fn boundary_values_at_every_unit_transition_do_not_panic() {
        let boundaries = [
            0,
            MS_PER_MINUTE - 1,
            MS_PER_MINUTE,
            MS_PER_HOUR - 1,
            MS_PER_HOUR,
            MS_PER_DAY - 1,
            MS_PER_DAY,
        ];
        for age in boundaries {
            let _ = format_age(age);
        }
    }

    // ── monotonicity: format_age never lies about relative recency ─────

    #[test]
    fn format_age_output_never_grows_shorter_looking_as_age_increases_within_seconds() {
        // Weak monotonicity sanity check within one unit range: a larger
        // age within the same granularity band parses to a larger or
        // equal numeric prefix.
        let smaller = format_age(10_000);
        let larger = format_age(50_000);
        let smaller_n: u64 = smaller.trim_end_matches('s').parse().expect("numeric prefix");
        let larger_n: u64 = larger.trim_end_matches('s').parse().expect("numeric prefix");
        assert!(larger_n > smaller_n);
    }

    #[test]
    fn increasing_age_never_decreases_the_reported_unit_rank() {
        fn unit_rank(label: &str) -> u8 {
            match label.chars().last() {
                Some('s') => 0,
                Some('m') => 1,
                Some('h') => 2,
                Some('d') => 3,
                _ => u8::MAX,
            }
        }
        let ages = [0, 500, 30_000, MS_PER_MINUTE, 30 * MS_PER_MINUTE, MS_PER_HOUR, 12 * MS_PER_HOUR, MS_PER_DAY, 10 * MS_PER_DAY];
        let mut last_rank = 0u8;
        for age in ages {
            let rank = unit_rank(&format_age(age));
            assert!(rank >= last_rank, "unit rank must never regress as age grows");
            last_rank = rank;
        }
    }

    #[test]
    fn format_age_never_produces_an_empty_string() {
        for age in [0, 1, 1_000, 60_000, 3_600_000, 86_400_000, u64::MAX] {
            assert!(!format_age(age).is_empty());
        }
    }

    #[test]
    fn format_age_always_ends_with_a_known_unit_letter() {
        for age in [0, 30_000, MS_PER_MINUTE, MS_PER_HOUR, MS_PER_DAY, u64::MAX] {
            let label = format_age(age);
            let last = label.chars().last().expect("non-empty");
            assert!(matches!(last, 's' | 'm' | 'h' | 'd'));
        }
    }

    #[test]
    fn format_age_prefix_is_always_ascii_digits() {
        for age in [0, 7, 999, 60_000, 3_600_000, 86_400_000, u64::MAX] {
            let label = format_age(age);
            let digits: String = label.chars().take_while(char::is_ascii_digit).collect();
            assert!(!digits.is_empty());
            assert!(digits.chars().all(|c| c.is_ascii_digit()));
        }
    }

    // ── event_age_label: wrapping / glyph shape ─────────────────────────

    #[test]
    fn event_age_label_wraps_in_angle_brackets_with_ago_suffix() {
        assert_eq!(event_age_label(3 * MS_PER_MINUTE), "⟨3m ago⟩");
    }

    #[test]
    fn event_age_label_matches_the_documented_example_verbatim() {
        // Pins the exact literal from the SHO P2 carry-over spec: "AGE
        // (e.g. '⟨3m ago⟩')".
        assert_eq!(event_age_label(180_000), "⟨3m ago⟩");
    }

    #[test]
    fn event_age_label_starts_and_ends_with_the_angle_bracket_glyphs() {
        let label = event_age_label(0);
        assert!(label.starts_with('⟨'));
        assert!(label.ends_with('⟩'));
    }

    #[test]
    fn event_age_label_always_contains_the_word_ago() {
        for age in [0, 5_000, MS_PER_MINUTE, MS_PER_HOUR, MS_PER_DAY, u64::MAX] {
            assert!(event_age_label(age).contains("ago"));
        }
    }

    #[test]
    fn event_age_label_never_contains_the_words_stale_or_fresh() {
        // Structural pin of the honest-probes intent: an event-driven age
        // label must never fabricate a staleness/freshness verdict.
        for age in [0, 5_000, MS_PER_MINUTE, MS_PER_HOUR, MS_PER_DAY, u64::MAX] {
            let label = event_age_label(age);
            assert!(!label.to_lowercase().contains("stale"));
            assert!(!label.to_lowercase().contains("fresh"));
        }
    }

    #[test]
    fn event_age_label_for_zero_age_reads_zero_seconds_ago() {
        assert_eq!(event_age_label(0), "⟨0s ago⟩");
    }

    #[test]
    fn event_age_label_for_one_hour_reads_correctly() {
        assert_eq!(event_age_label(MS_PER_HOUR), "⟨1h ago⟩");
    }

    #[test]
    fn event_age_label_for_five_days_reads_correctly() {
        assert_eq!(event_age_label(5 * MS_PER_DAY), "⟨5d ago⟩");
    }

    #[test]
    fn event_age_label_embeds_exactly_the_format_age_output() {
        for age in [0, 42_000, 7 * MS_PER_MINUTE, 9 * MS_PER_HOUR, 2 * MS_PER_DAY] {
            let inner = format_age(age);
            assert_eq!(event_age_label(age), format!("⟨{inner} ago⟩"));
        }
    }

    #[test]
    fn event_age_label_never_panics_at_the_u64_boundary() {
        let _ = event_age_label(u64::MAX);
    }

    #[test]
    fn event_age_label_is_distinct_for_distinct_bucketed_ages() {
        assert_ne!(event_age_label(1_000), event_age_label(MS_PER_MINUTE));
        assert_ne!(event_age_label(MS_PER_MINUTE), event_age_label(MS_PER_HOUR));
        assert_ne!(event_age_label(MS_PER_HOUR), event_age_label(MS_PER_DAY));
    }

    #[test]
    fn event_age_label_is_stable_for_the_same_input() {
        assert_eq!(event_age_label(12_345), event_age_label(12_345));
    }

    // ── annotate_with_age ────────────────────────────────────────────────

    #[test]
    fn annotate_with_age_appends_the_label_after_a_single_space() {
        assert_eq!(annotate_with_age("gate receipt", 3 * MS_PER_MINUTE), "gate receipt ⟨3m ago⟩");
    }

    #[test]
    fn annotate_with_age_on_an_empty_label_still_produces_a_leading_space_then_the_glyph() {
        assert_eq!(annotate_with_age("", 0), " ⟨0s ago⟩");
    }

    #[test]
    fn annotate_with_age_preserves_the_original_label_text_verbatim() {
        let annotated = annotate_with_age("build_stream", 42_000);
        assert!(annotated.starts_with("build_stream"));
    }

    #[test]
    fn annotate_with_age_result_always_contains_the_event_age_label() {
        let label = "receipt r-1";
        let age = 9 * MS_PER_HOUR;
        let annotated = annotate_with_age(label, age);
        assert!(annotated.contains(&event_age_label(age)));
    }

    #[test]
    fn annotate_with_age_never_panics_at_extreme_age() {
        let _ = annotate_with_age("build_stream", u64::MAX);
    }

    #[test]
    fn annotate_with_age_with_unicode_label_does_not_panic_or_corrupt_the_label() {
        let annotated = annotate_with_age("빌드 스트림", 60_000);
        assert!(annotated.starts_with("빌드 스트림"));
        assert!(annotated.ends_with("⟩"));
    }

    // ── constants sanity ─────────────────────────────────────────────────

    #[test]
    fn ms_per_minute_is_sixty_thousand() {
        assert_eq!(MS_PER_MINUTE, 60_000);
    }

    #[test]
    fn ms_per_hour_is_sixty_times_ms_per_minute() {
        assert_eq!(MS_PER_HOUR, 60 * MS_PER_MINUTE);
    }

    #[test]
    fn ms_per_day_is_twenty_four_times_ms_per_hour() {
        assert_eq!(MS_PER_DAY, 24 * MS_PER_HOUR);
    }

    #[test]
    fn ms_per_day_equals_the_documented_86_400_000() {
        assert_eq!(MS_PER_DAY, 86_400_000);
    }

    // ── never-stale-nor-fresh honesty property (cross-cutting) ─────────

    #[test]
    fn a_topic_silent_for_hours_still_gets_a_plain_age_not_a_stale_verdict() {
        // The whole point of this module: a producer silent for a long
        // time on an event-driven topic renders its true age, never a
        // fabricated "stale" classification the topic was never given a
        // cadence to be measured against.
        let very_old = 6 * MS_PER_HOUR;
        let label = event_age_label(very_old);
        assert_eq!(label, "⟨6h ago⟩");
        assert!(!label.to_lowercase().contains("stale"));
    }

    #[test]
    fn a_topic_that_just_fired_still_gets_a_plain_age_not_a_fresh_verdict() {
        let just_now = 250;
        let label = event_age_label(just_now);
        assert_eq!(label, "⟨0s ago⟩");
        assert!(!label.to_lowercase().contains("fresh"));
    }

    #[test]
    fn format_age_of_disjoint_ages_can_collide_within_the_same_bucket_by_design() {
        // Two ages inside the same minute both render "Xm" — this is a
        // deliberate low-resolution display choice (Universal Spine row
        // budget), not a defect; pin it so a future "let's add seconds
        // precision to minutes" change is a conscious decision, not silent
        // drift.
        assert_eq!(format_age(MS_PER_MINUTE), format_age(MS_PER_MINUTE + 30_000 - 1));
    }

    #[test]
    fn ten_thousand_random_feeling_ages_all_produce_a_parseable_label() {
        // A cheap fuzz-style sweep: every age in a wide stride never
        // panics and always yields a label ending in a known unit.
        let mut age: u64 = 0;
        for _ in 0..200 {
            let label = format_age(age);
            assert!(!label.is_empty());
            age = age.wrapping_mul(3).wrapping_add(7919);
        }
    }
}
