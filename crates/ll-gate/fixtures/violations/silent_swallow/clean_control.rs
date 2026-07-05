//! Negative control (T0.6, pattern 2) — near-miss code that must produce
//! **zero** `silent-swallow` violations, proving the scanner's precision:
//! `.is_ok()` is not `.ok()`, a *named* `let _prefixed = ..` is not a fully
//! discarded `let _ = ..`, and `.unwrap_or(0)`/`.unwrap_or(false)` are
//! ordinary (non-sentinel) defaults.

/// Checks success without discarding anything (`.is_ok()`, not `.ok()`).
pub fn checks_ok(input: &str) -> bool {
    input.parse::<i32>().is_ok()
}

/// Names the discarded binding instead of using a bare `_`.
pub fn names_the_binding(input: &str) {
    let _parsed_but_unused: Result<i32, _> = input.parse::<i32>();
}

/// A plain numeric default — `0` is not a success sentinel.
pub fn safe_default_zero(count: Option<i32>) -> i32 {
    count.unwrap_or(0)
}

/// A plain boolean default of `false` — not a success sentinel (`true` is).
pub fn safe_default_false(flag: Option<bool>) -> bool {
    flag.unwrap_or(false)
}
