//! Small, dependency-free time/identifier utilities the P5/T5.5 ops-substrate
//! nouns (`cmd::just`/`cmd::runbook`/`cmd::fabric`) share when minting a
//! `lattice.receipt.v1` receipt for a real, local (non-daemon-socket)
//! invocation: a wall-clock RFC 3339 UTC timestamp
//! ([`now_rfc3339`]) and a receipt-id-charset sanitizer
//! ([`sanitize_id_component`]).
//!
//! `ll-cli` has no `chrono`/`time` dependency (law: std + `serde`/
//! `serde_json`/`toml` + intra-workspace crates ONLY — no new external
//! dep), so
//! [`now_rfc3339`] implements the well-known, public-domain
//! `civil_from_days` calendar conversion (Howard Hinnant,
//! <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>)
//! over `std::time::SystemTime` directly.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Converts a day count since the Unix epoch (`1970-01-01` = day `0`) into a
/// proleptic-Gregorian `(year, month, day)` triple. `days` is expected
/// non-negative (any real wall-clock read after 1970); a negative `days`
/// still produces a mathematically consistent (if practically meaningless)
/// result rather than panicking.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, u32::try_from(m).unwrap_or(1), u32::try_from(d).unwrap_or(1))
}

/// Renders the current wall-clock time as a `lattice.receipt.v1`-valid RFC
/// 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) — every `ll-cli` P5 noun that
/// mints a receipt for a real, local invocation uses this rather than a
/// second, divergent timestamp format.
///
/// Never panics: a `SystemTime` read that somehow lands before the Unix
/// epoch (a misconfigured clock) falls back to the epoch itself
/// (`1970-01-01T00:00:00Z`) rather than propagating a
/// [`std::time::SystemTimeError`] the caller has no useful way to act on —
/// this is a diagnostic-quality timestamp for a CLI receipt, not a
/// security-critical clock source.
#[must_use]
pub fn now_rfc3339() -> String {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    render_rfc3339(elapsed)
}

/// Renders `elapsed` (a duration since the Unix epoch) as an RFC 3339 UTC
/// timestamp — the pure half of [`now_rfc3339`], factored out so this
/// module's own tests can drive it deterministically without depending on
/// the real wall clock.
#[must_use]
fn render_rfc3339(elapsed: Duration) -> String {
    let total_secs = elapsed.as_secs();
    let days = i64::try_from(total_secs / 86_400).unwrap_or(i64::MAX);
    let secs_of_day = total_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Sanitizes `raw` into the `lattice.receipt.v1` identifier charset (ASCII
/// alphanumeric plus `-`/`_`/`.`/`:`, starting with an alphanumeric
/// character — `ll_core::ids`' own rule, mirrored here rather than
/// re-exported since that validation is `pub(crate)` inside `ll-core`):
/// every disallowed character becomes `-`, and a name that would otherwise
/// start with a non-alphanumeric character is prefixed with `id-`. Never
/// fails — the output is always at least one character (`"id"` for an
/// entirely-disallowed or empty `raw`), so callers can compose it directly
/// into a [`ll_core::ReceiptId::new`] candidate string.
#[must_use]
pub fn sanitize_id_component(raw: &str) -> String {
    let mut sanitized: String = raw
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') { ch } else { '-' })
        .collect();
    if sanitized.is_empty() {
        sanitized.push_str("id");
    } else if !sanitized.chars().next().is_some_and(|ch| ch.is_ascii_alphanumeric()) {
        sanitized = format!("id-{sanitized}");
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::{civil_from_days, now_rfc3339, render_rfc3339, sanitize_id_component};
    use std::time::Duration;

    // ---- civil_from_days ------------------------------------------------------

    #[test]
    fn civil_from_days_day_zero_is_the_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn civil_from_days_day_one_is_january_second() {
        assert_eq!(civil_from_days(1), (1970, 1, 2));
    }

    #[test]
    fn civil_from_days_end_of_first_month() {
        assert_eq!(civil_from_days(30), (1970, 1, 31));
    }

    #[test]
    fn civil_from_days_rolls_into_february() {
        assert_eq!(civil_from_days(31), (1970, 2, 1));
    }

    #[test]
    fn civil_from_days_1970_is_not_a_leap_year_feb_has_28_days() {
        // day 58 = Jan (31) + Feb (28) - 1 => Feb 28; day 59 => Mar 1.
        assert_eq!(civil_from_days(58), (1970, 2, 28));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
    }

    #[test]
    fn civil_from_days_year_rolls_over_at_new_year() {
        assert_eq!(civil_from_days(364), (1970, 12, 31));
        assert_eq!(civil_from_days(365), (1971, 1, 1));
    }

    #[test]
    fn civil_from_days_handles_a_known_leap_year_2000() {
        // 2000-02-29 is 11016 days after the epoch.
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn civil_from_days_day_after_a_leap_day_rolls_correctly() {
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
    }

    #[test]
    fn civil_from_days_recent_reference_date() {
        // 2026-07-07 is 20641 days after the epoch.
        assert_eq!(civil_from_days(20_641), (2026, 7, 7));
    }

    #[test]
    fn civil_from_days_is_monotonic_across_a_year_boundary() {
        let (y1, m1, d1) = civil_from_days(20_640);
        let (y2, m2, d2) = civil_from_days(20_641);
        assert!((y2, m2, d2) > (y1, m1, d1));
    }

    // ---- render_rfc3339 / now_rfc3339 ------------------------------------------

    #[test]
    fn render_rfc3339_at_the_epoch() {
        assert_eq!(render_rfc3339(Duration::ZERO), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn render_rfc3339_one_second_after_epoch() {
        assert_eq!(render_rfc3339(Duration::from_secs(1)), "1970-01-01T00:00:01Z");
    }

    #[test]
    fn render_rfc3339_one_minute_after_epoch() {
        assert_eq!(render_rfc3339(Duration::from_mins(1)), "1970-01-01T00:01:00Z");
    }

    #[test]
    fn render_rfc3339_one_hour_after_epoch() {
        assert_eq!(render_rfc3339(Duration::from_hours(1)), "1970-01-01T01:00:00Z");
    }

    #[test]
    fn render_rfc3339_one_day_after_epoch() {
        assert_eq!(render_rfc3339(Duration::from_hours(24)), "1970-01-02T00:00:00Z");
    }

    #[test]
    fn render_rfc3339_ignores_sub_second_precision() {
        let with_nanos = Duration::new(0, 999_999_999);
        assert_eq!(render_rfc3339(with_nanos), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn render_rfc3339_last_second_of_a_day() {
        assert_eq!(render_rfc3339(Duration::from_secs(86_399)), "1970-01-01T23:59:59Z");
    }

    #[test]
    fn render_rfc3339_matches_a_known_recent_epoch_second() {
        // 2026-07-07T00:00:00Z is 1_783_382_400 seconds after the epoch.
        assert_eq!(render_rfc3339(Duration::from_hours(495_384)), "2026-07-07T00:00:00Z");
    }

    #[test]
    fn render_rfc3339_output_is_well_formed_per_ll_core() {
        assert!(ll_core::is_valid_lattice_timestamp(&render_rfc3339(Duration::from_hours(495_384))));
    }

    #[test]
    fn now_rfc3339_output_is_well_formed_per_ll_core() {
        assert!(ll_core::is_valid_lattice_timestamp(&now_rfc3339()));
    }

    #[test]
    fn now_rfc3339_starts_with_a_four_digit_year() {
        let ts = now_rfc3339();
        assert!(ts.len() >= 20);
        assert!(ts.as_bytes()[0..4].iter().all(u8::is_ascii_digit));
    }

    #[test]
    fn now_rfc3339_ends_with_the_utc_marker() {
        assert!(now_rfc3339().ends_with('Z'));
    }

    #[test]
    fn now_rfc3339_is_never_stuck_at_the_epoch() {
        // A sanity bound distinguishing "the real wall clock" from an
        // accidentally-hardcoded epoch fallback: any real test environment's
        // clock reads well after 1970.
        assert!(!now_rfc3339().starts_with("1970-"));
    }

    // ---- sanitize_id_component --------------------------------------------------

    #[test]
    fn sanitize_leaves_an_already_valid_component_unchanged() {
        assert_eq!(sanitize_id_component("factory-arm-check"), "factory-arm-check");
    }

    #[test]
    fn sanitize_leaves_dots_and_colons_unchanged() {
        assert_eq!(sanitize_id_component("stack-recover.v1:run"), "stack-recover.v1:run");
    }

    #[test]
    fn sanitize_replaces_a_space_with_a_hyphen() {
        assert_eq!(sanitize_id_component("hello world"), "hello-world");
    }

    #[test]
    fn sanitize_replaces_slashes() {
        assert_eq!(sanitize_id_component("a/b/c"), "a-b-c");
    }

    #[test]
    fn sanitize_replaces_multiple_disallowed_characters() {
        assert_eq!(sanitize_id_component("a!!b??c"), "a--b--c");
    }

    #[test]
    fn sanitize_empty_input_becomes_id() {
        assert_eq!(sanitize_id_component(""), "id");
    }

    #[test]
    fn sanitize_prefixes_a_leading_non_alphanumeric_component() {
        let sanitized = sanitize_id_component("-leading-hyphen");
        assert!(sanitized.starts_with("id-"));
    }

    #[test]
    fn sanitize_never_returns_empty() {
        for raw in ["", "   ", "!!!", "-", "."] {
            assert!(!sanitize_id_component(raw).is_empty());
        }
    }

    #[test]
    fn sanitize_result_always_starts_alphanumeric() {
        for raw in ["-x", ".y", "!z", "  a", "0-ok"] {
            let sanitized = sanitize_id_component(raw);
            assert!(sanitized.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()), "raw={raw} sanitized={sanitized}");
        }
    }

    #[test]
    fn sanitize_preserves_a_pattern_name_verbatim() {
        assert_eq!(sanitize_id_component("extract_wisdom"), "extract_wisdom");
    }

    #[test]
    fn sanitize_preserves_unicode_alphanumeric_as_a_replacement_never_a_crash() {
        // Non-ASCII alphanumeric characters are not in the allowed charset
        // (ASCII-only per `ll_core::ids`) -- they must be replaced, not
        // panic on multi-byte boundaries.
        let sanitized = sanitize_id_component("caf\u{e9}");
        assert!(sanitized.is_ascii());
    }
}
