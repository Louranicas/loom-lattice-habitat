//! Negative control (T0.6, pattern 6) — a typed-ID parameter, a private
//! (non-`pub`) function with a stringly id, and a plural `..._ids: Vec<..>`
//! collection parameter must all produce **zero** `stringly-id-at-boundary`
//! violations.

/// A typed ID newtype — this is exactly the shape `ll-core` commits to.
pub struct BayId(u64);

/// The typed-ID parameter is not flagged.
pub fn seat(bay_id: BayId) -> u64 {
    bay_id.0
}

/// A private helper is out of the *public* API boundary, so it is not
/// flagged even though its parameter is a bare `String`.
fn internal_helper(bay_id: String) -> usize {
    bay_id.len()
}

/// A plural `_ids` collection parameter is a different shape (not a single
/// stringly-typed scalar ID) and is not flagged.
pub fn seat_many(bay_ids: Vec<String>) -> usize {
    bay_ids.len()
}
