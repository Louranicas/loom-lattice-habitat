//! Individual anti-pattern detectors (T0.6). Each module exposes a `scan`
//! function that takes one file's already-masked source (see
//! [`crate::mask`]) plus its path, returning the [`crate::violation::Violation`]s
//! it found. [`crate::engine`] is the only caller that decides which masked
//! variant each detector receives.

/// `curl -sf`/`curl -fs` — silent + fail-fast swallows the HTTP status.
pub mod curl_sf_jq;
/// The banned `focus-next-pane` zellij action, any spelling.
pub mod focus_next_pane;
/// `.ok()` / `let _ = ...;` / `.unwrap_or(<success sentinel>)`.
pub mod silent_swallow;
/// A `pub fn` parameter named `..._id` typed as a bare `String`/`&str`.
pub mod stringly_ids;
/// A `fabric` invocation missing its content-hash pin proof.
pub mod unpinned_fabric;
/// `.unwrap(`/`.expect(` calls outside `#[cfg(test)]`.
pub mod unwrap_expect;
