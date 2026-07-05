//! Fixture — a realistic *clean* module: no seeded violation of any of the
//! six T0.6 patterns should be found anywhere in this file.

/// A newtype ID, exactly the shape `stringly_ids` wants at API boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BayId(u64);

/// Seats a loom into a bay, taking a typed ID rather than a bare `String`.
///
/// # Errors
///
/// Returns an error string when `bay_id` is the reserved zero value.
pub fn seat(bay_id: BayId) -> Result<(), String> {
    if bay_id.0 == 0 {
        return Err("bay 0 is reserved".to_string());
    }
    Ok(())
}

/// Parses a count, propagating any parse failure to the caller instead of
/// discarding it.
///
/// # Errors
///
/// Returns the underlying [`std::num::ParseIntError`] on invalid input.
pub fn parse_count(input: &str) -> Result<u32, std::num::ParseIntError> {
    input.parse::<u32>()
}

#[cfg(test)]
mod tests {
    use super::{parse_count, seat, BayId};

    #[test]
    fn seat_rejects_reserved_id() {
        assert!(seat(BayId(0)).is_err());
    }

    #[test]
    fn seat_accepts_nonzero_id() {
        assert!(seat(BayId(1)).is_ok());
    }

    #[test]
    fn parse_count_parses_valid_input() {
        assert_eq!(parse_count("42").unwrap(), 42);
    }

    #[test]
    fn parse_count_reports_invalid_input() {
        assert!(parse_count("nope").is_err());
    }
}
