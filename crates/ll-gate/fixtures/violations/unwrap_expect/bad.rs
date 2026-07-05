//! Seeded violation fixture (T0.6, pattern 1) — every function below must
//! be flagged by `ll-gate-scan` as `unwrap-expect-in-prod`.

/// Parses `input`, panicking on failure instead of propagating the error.
pub fn parse_or_panic(input: &str) -> i32 {
    input.parse::<i32>().unwrap()
}

/// Reads the first element, panicking with a message on an empty slice.
pub fn first_or_panic(values: &[i32]) -> i32 {
    *values.first().expect("values must not be empty")
}
