//! Human-first + `--json` exact-protocol-mirror rendering (T2.3).
//!
//! Law (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §8): "human-first
//! output, `--json` = exact protocol mirror (parity-tested)". [`render_json`]
//! is therefore the single load-bearing function every `cmd::<noun>::run`
//! leaf calls for its `--json` branch: it prints exactly what a socket round
//! trip would have sent for the same [`Response`] — never a reshaped,
//! relabeled, or pretty-printed view. [`render_human`] is a separate,
//! best-effort summary derived from the same `Response`; only
//! [`render_json`]'s byte output is a stability guarantee (see
//! `tests/json_parity.rs`).

use ll_protocol::Response;

/// Renders `response` as the CLI's `--json` output: an EXACT, unmodified
/// mirror of the wire response (`serde_json::to_string`, no pretty-printing,
/// no field reshaping, no reordering). This is the byte string
/// `json_parity` tests compare against a direct daemon-side dispatch.
#[must_use]
pub fn render_json(response: &Response) -> String {
    serde_json::to_string(response).unwrap_or_else(|err| {
        format!(
            "{{\"id\":null,\"error\":{{\"code\":{},\"message\":\"failed to render response as json: {err}\"}}}}",
            ll_protocol::CODE_INTERNAL_ERROR
        )
    })
}

/// Renders `response` as a human-first summary line.
///
/// Best-effort only: this is not a wire-format guarantee and its exact text
/// may change between releases — only [`render_json`]'s output is
/// byte-stable.
#[must_use]
pub fn render_human(response: &Response) -> String {
    if let Some(result) = response.outcome.result() {
        format!("OK   id={} result={result}", response.id)
    } else if let Some(error) = response.outcome.error() {
        format!("FAIL id={} code={} message={}", response.id, error.code, error.message)
    } else {
        format!("?    id={} (malformed response)", response.id)
    }
}

/// Renders `response` per the caller's `--json` preference: [`render_json`]
/// when `json` is `true`, [`render_human`] otherwise. Convenience wrapper
/// every `cmd::<noun>::run` leaf calls exactly once.
#[must_use]
pub fn render(response: &Response, json: bool) -> String {
    if json {
        render_json(response)
    } else {
        render_human(response)
    }
}

#[cfg(test)]
mod tests {
    use ll_protocol::{MessageId, ProtocolError, Response};
    use serde_json::json;

    use super::{render, render_human, render_json};

    fn success_response() -> Response {
        Response::success(1u64, json!({"ok": true, "n": 7}))
    }

    fn failure_response() -> Response {
        Response::failure(2u64, ProtocolError::new(-32601, "method not found: bay.unknown"))
    }

    // ---- render_json: exact protocol mirror ------------------------------

    #[test]
    fn render_json_matches_serde_json_to_string_for_success() {
        let response = success_response();
        assert_eq!(render_json(&response), serde_json::to_string(&response).unwrap());
    }

    #[test]
    fn render_json_matches_serde_json_to_string_for_failure() {
        let response = failure_response();
        assert_eq!(render_json(&response), serde_json::to_string(&response).unwrap());
    }

    #[test]
    fn render_json_contains_exact_wire_field_names() {
        let text = render_json(&success_response());
        assert!(text.contains("\"id\""));
        assert!(text.contains("\"result\""));
        assert!(!text.contains("\"error\""));
    }

    #[test]
    fn render_json_of_a_failure_contains_the_error_object_not_a_result() {
        let text = render_json(&failure_response());
        assert!(text.contains("\"error\""));
        assert!(!text.contains("\"result\""));
    }

    #[test]
    fn render_json_is_not_pretty_printed() {
        let text = render_json(&success_response());
        assert!(!text.contains('\n'), "render_json must be a single compact line");
    }

    #[test]
    fn render_json_round_trips_back_into_a_response() {
        let original = success_response();
        let text = render_json(&original);
        let back: Response = serde_json::from_str(&text).expect("round trips");
        assert_eq!(back, original);
    }

    #[test]
    fn render_json_is_deterministic_for_the_same_response() {
        let response = failure_response();
        assert_eq!(render_json(&response), render_json(&response));
    }

    #[test]
    fn render_json_differs_between_distinct_responses() {
        assert_ne!(render_json(&success_response()), render_json(&failure_response()));
    }

    #[test]
    fn render_json_preserves_the_correlation_id() {
        let response = Response::success(MessageId::Text("req-42".to_string()), json!(null));
        assert!(render_json(&response).contains("req-42"));
    }

    #[test]
    fn render_json_preserves_a_numeric_correlation_id() {
        let response = Response::success(99u64, json!(null));
        assert!(render_json(&response).contains("99"));
    }

    #[test]
    fn render_json_preserves_error_code_and_message() {
        let response = failure_response();
        let text = render_json(&response);
        assert!(text.contains("-32601"));
        assert!(text.contains("method not found: bay.unknown"));
    }

    #[test]
    fn render_json_preserves_nested_result_structure() {
        let response = Response::success(1u64, json!({"looms": [{"loom_id": "loom-1"}]}));
        let text = render_json(&response);
        assert!(text.contains("loom-1"));
    }

    // ---- render_human -----------------------------------------------------

    #[test]
    fn render_human_marks_success_as_ok() {
        assert!(render_human(&success_response()).starts_with("OK"));
    }

    #[test]
    fn render_human_marks_failure_as_fail() {
        assert!(render_human(&failure_response()).starts_with("FAIL"));
    }

    #[test]
    fn render_human_includes_the_correlation_id() {
        assert!(render_human(&success_response()).contains("id=1"));
    }

    #[test]
    fn render_human_includes_the_error_code_on_failure() {
        assert!(render_human(&failure_response()).contains("code=-32601"));
    }

    #[test]
    fn render_human_includes_the_error_message_on_failure() {
        assert!(render_human(&failure_response()).contains("method not found: bay.unknown"));
    }

    #[test]
    fn render_human_includes_the_result_value_on_success() {
        assert!(render_human(&success_response()).contains("true"));
    }

    #[test]
    fn render_human_differs_from_render_json_for_the_same_response() {
        let response = success_response();
        assert_ne!(render_human(&response), render_json(&response));
    }

    #[test]
    fn render_human_is_a_single_line() {
        assert!(!render_human(&success_response()).contains('\n'));
        assert!(!render_human(&failure_response()).contains('\n'));
    }

    // ---- render: json-flag dispatch -----------------------------------

    #[test]
    fn render_with_json_true_matches_render_json() {
        let response = success_response();
        assert_eq!(render(&response, true), render_json(&response));
    }

    #[test]
    fn render_with_json_false_matches_render_human() {
        let response = success_response();
        assert_eq!(render(&response, false), render_human(&response));
    }

    #[test]
    fn render_with_json_true_on_failure_matches_render_json() {
        let response = failure_response();
        assert_eq!(render(&response, true), render_json(&response));
    }

    #[test]
    fn render_with_json_false_on_failure_matches_render_human() {
        let response = failure_response();
        assert_eq!(render(&response, false), render_human(&response));
    }
}
