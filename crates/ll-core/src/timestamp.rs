//! Lightweight RFC 3339 timestamp validation for `lattice.receipt.v1`'s `ts`
//! field, without pulling in a full date/time dependency — `ll-core` stays a
//! pure, dependency-light types crate (no IO/PTY/HTTP, per
//! `ARCHITECTURE_CRATES.md` §1).

use crate::error::CoreError;

fn byte_at(bytes: &[u8], i: usize) -> Option<u8> {
    bytes.get(i).copied()
}

fn two_digit_value(bytes: &[u8], i: usize) -> Option<u32> {
    let hi = byte_at(bytes, i).filter(u8::is_ascii_digit)?;
    let lo = byte_at(bytes, i + 1).filter(u8::is_ascii_digit)?;
    Some(u32::from(hi - b'0') * 10 + u32::from(lo - b'0'))
}

fn two_digit_in_range(bytes: &[u8], i: usize, lo: u32, hi: u32) -> bool {
    two_digit_value(bytes, i).is_some_and(|v| (lo..=hi).contains(&v))
}

/// Returns `true` if `ts` is a syntactically well-formed RFC 3339 UTC-ish
/// timestamp of the shape `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`.
///
/// This is a structural check (byte layout + digit/range checks), not a full
/// calendar validator: it rejects `13` as a month or `32` as a day, but does
/// not check month-length or leap-year rules. That is a deliberate trade-off
/// — `ll-core` has no IO/HTTP/PTY and stays free of a full date/time crate;
/// callers that need calendar-exact validation can layer it on top.
#[must_use]
pub fn is_valid_lattice_timestamp(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let is_year = bytes
        .get(0..4)
        .is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    if !is_year {
        return false;
    }
    if byte_at(bytes, 4) != Some(b'-') {
        return false;
    }
    if !two_digit_in_range(bytes, 5, 1, 12) {
        return false;
    }
    if byte_at(bytes, 7) != Some(b'-') {
        return false;
    }
    if !two_digit_in_range(bytes, 8, 1, 31) {
        return false;
    }
    if !matches!(byte_at(bytes, 10), Some(b'T' | b't')) {
        return false;
    }
    if !two_digit_in_range(bytes, 11, 0, 23) {
        return false;
    }
    if byte_at(bytes, 13) != Some(b':') {
        return false;
    }
    if !two_digit_in_range(bytes, 14, 0, 59) {
        return false;
    }
    if byte_at(bytes, 16) != Some(b':') {
        return false;
    }
    // Upper bound 60 tolerates a leap second.
    if !two_digit_in_range(bytes, 17, 0, 60) {
        return false;
    }

    let mut idx = 19;
    if byte_at(bytes, idx) == Some(b'.') {
        idx += 1;
        let frac_start = idx;
        while byte_at(bytes, idx).is_some_and(|b| b.is_ascii_digit()) {
            idx += 1;
        }
        if idx == frac_start {
            return false; // '.' with no digits following
        }
    }
    match byte_at(bytes, idx) {
        Some(b'Z' | b'z') => idx + 1 == bytes.len(),
        Some(b'+' | b'-') => {
            let hh_idx = idx + 1;
            two_digit_in_range(bytes, hh_idx, 0, 23)
                && byte_at(bytes, hh_idx + 2) == Some(b':')
                && two_digit_in_range(bytes, hh_idx + 3, 0, 59)
                && hh_idx + 5 == bytes.len()
        }
        _ => false,
    }
}

/// Validates `ts` as a `lattice.receipt.v1` timestamp.
///
/// # Errors
///
/// Returns [`CoreError::InvalidTimestamp`] if `ts` is not a well-formed
/// RFC 3339 timestamp per [`is_valid_lattice_timestamp`].
pub fn validate_timestamp(ts: &str) -> Result<(), CoreError> {
    if is_valid_lattice_timestamp(ts) {
        Ok(())
    } else {
        Err(CoreError::InvalidTimestamp(ts.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{is_valid_lattice_timestamp, validate_timestamp};
    use crate::error::CoreError;

    #[test]
    fn accepts_basic_utc_timestamp() {
        assert!(is_valid_lattice_timestamp("2026-07-06T04:44:00Z"));
    }

    #[test]
    fn accepts_lowercase_t_and_z() {
        assert!(is_valid_lattice_timestamp("2026-07-06t04:44:00z"));
    }

    #[test]
    fn accepts_fractional_seconds() {
        assert!(is_valid_lattice_timestamp("2026-07-06T04:44:00.123456Z"));
    }

    #[test]
    fn accepts_single_digit_fraction() {
        assert!(is_valid_lattice_timestamp("2026-07-06T04:44:00.1Z"));
    }

    #[test]
    fn accepts_positive_offset() {
        assert!(is_valid_lattice_timestamp("2026-07-06T04:44:00+05:30"));
    }

    #[test]
    fn accepts_negative_offset() {
        assert!(is_valid_lattice_timestamp("2026-07-06T04:44:00-08:00"));
    }

    #[test]
    fn accepts_leap_second() {
        assert!(is_valid_lattice_timestamp("2026-07-06T23:59:60Z"));
    }

    #[test]
    fn rejects_too_short_string() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44"));
    }

    #[test]
    fn rejects_empty_string() {
        assert!(!is_valid_lattice_timestamp(""));
    }

    #[test]
    fn rejects_missing_date_separators() {
        assert!(!is_valid_lattice_timestamp("20260706T044400Z"));
    }

    #[test]
    fn rejects_missing_t_separator() {
        assert!(!is_valid_lattice_timestamp("2026-07-06 04:44:00Z"));
    }

    #[test]
    fn rejects_month_out_of_range() {
        assert!(!is_valid_lattice_timestamp("2026-13-06T04:44:00Z"));
    }

    #[test]
    fn rejects_month_zero() {
        assert!(!is_valid_lattice_timestamp("2026-00-06T04:44:00Z"));
    }

    #[test]
    fn rejects_day_out_of_range() {
        assert!(!is_valid_lattice_timestamp("2026-07-32T04:44:00Z"));
    }

    #[test]
    fn rejects_hour_out_of_range() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T24:44:00Z"));
    }

    #[test]
    fn rejects_minute_out_of_range() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:60:00Z"));
    }

    #[test]
    fn rejects_second_out_of_range() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44:61Z"));
    }

    #[test]
    fn rejects_missing_zone() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44:00"));
    }

    #[test]
    fn rejects_dot_with_no_fraction_digits() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44:00.Z"));
    }

    #[test]
    fn rejects_non_digit_year() {
        assert!(!is_valid_lattice_timestamp("202X-07-06T04:44:00Z"));
    }

    #[test]
    fn rejects_malformed_offset_missing_colon() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44:00+0530"));
    }

    #[test]
    fn rejects_trailing_garbage_after_zone() {
        assert!(!is_valid_lattice_timestamp("2026-07-06T04:44:00Zgarbage"));
    }

    #[test]
    fn validate_timestamp_ok_for_valid_input() {
        assert!(validate_timestamp("2026-07-06T04:44:00Z").is_ok());
    }

    #[test]
    fn validate_timestamp_err_for_invalid_input() {
        let err = validate_timestamp("not-a-timestamp").expect_err("must fail");
        assert_eq!(err, CoreError::InvalidTimestamp("not-a-timestamp".to_string()));
    }
}
