//! Negative control (T0.6, pattern 1) — this file must produce **zero**
//! `unwrap-expect-in-prod` violations: the only `.unwrap()`/`.expect(` calls
//! live inside `#[cfg(test)]`, which `ll-gate` exempts (matching the
//! `clippy.toml` `allow-unwrap-in-tests` carve-out).

/// Parses `input`, propagating any failure instead of panicking.
///
/// # Errors
///
/// Returns the underlying [`std::num::ParseIntError`] on invalid input.
pub fn safe_parse(input: &str) -> Result<i32, std::num::ParseIntError> {
    input.parse::<i32>()
}

#[cfg(test)]
mod tests {
    use super::safe_parse;

    #[test]
    fn parses_ok_value() {
        assert_eq!(safe_parse("42").unwrap(), 42);
    }

    #[test]
    fn parses_invalid_value_as_error() {
        safe_parse("nope").expect_err("must be an error");
    }
}
