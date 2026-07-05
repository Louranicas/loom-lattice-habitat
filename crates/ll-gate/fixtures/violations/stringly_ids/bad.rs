//! Seeded violation fixture (T0.6, pattern 6) — both `pub fn` parameters
//! below must be flagged as `stringly-id-at-boundary`: `ll-core` commits to
//! typed IDs (`BayId`, `LoomId`, `SeatId`, `ReceiptId`, ...), so a bare
//! `String`/`&str` parameter named `..._id` reopens that hole.

/// Seats a loom using a bare `String` bay id instead of `BayId`.
///
/// Note: this fixture file is scanned as text only, never compiled, so an
/// unused parameter here is not a compiler warning to worry about.
pub fn seat_by_string_id(bay_id: String) -> usize {
    bay_id.len()
}

/// Looks up a loom using a bare `&str` loom id instead of `LoomId`.
pub fn lookup_by_str_id(loom_id: &str) -> usize {
    loom_id.len()
}
