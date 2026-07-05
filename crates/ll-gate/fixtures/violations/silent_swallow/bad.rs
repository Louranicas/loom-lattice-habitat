//! Seeded violation fixture (T0.6, pattern 2) — every function below must
//! be flagged by `ll-gate-scan` as `silent-swallow`.

/// Discards a parse failure via `.ok()` instead of surfacing it.
pub fn discard_via_ok(input: &str) {
    input.parse::<i32>().ok();
}

/// Discards a parse failure via a fully-anonymous `let _ = ...;` binding.
pub fn discard_via_let_underscore(input: &str) {
    let _ = input.parse::<i32>();
}

/// Masks a parse failure behind the boolean success sentinel `true`.
pub fn mask_bool_as_healthy(input: &str) -> bool {
    input.parse::<i32>().map(|_| true).unwrap_or(true)
}

/// Masks a parse failure behind the quoted success sentinel `"healthy"`.
pub fn mask_string_as_healthy(input: &str) -> &str {
    input.parse::<i32>().map(|_| "value").unwrap_or("healthy")
}
