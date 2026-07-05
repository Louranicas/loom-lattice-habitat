//! `Message`: the wire-level union of the three `v1` protocol shapes
//! (request envelope, response envelope, event).
//!
//! # Disambiguation law
//!
//! [`Message`] is `#[serde(untagged)]`: no type tag travels on the wire.
//! This is sound because the three shapes have disjoint *required* field
//! sets:
//!
//! - [`crate::envelope::Envelope`] requires `id` + `method`.
//! - [`crate::response::Response`] requires `id` + exactly one of
//!   `result`/`error`.
//! - [`crate::event::Event`] requires `topic` + `sequence` + `payload` (no
//!   `id`).
//!
//! A JSON object missing `method` can never satisfy `Envelope`; one missing
//! both `result` and `error` (or carrying both) can never satisfy
//! `Response` (see [`crate::response::ResponseOutcome`]'s
//! `deny_unknown_fields` law); one missing `topic` can never satisfy
//! `Event`. Untagged deserialization therefore has exactly one matching
//! variant for any well-formed `v1` message, tried in the declared order
//! (`Request`, `Response`, `Event`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::envelope::Envelope;
use crate::event::Event;
use crate::response::Response;

/// Discriminates a decoded [`Message`] without matching on its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// A request envelope (`{id, method, params}`).
    Request,
    /// A response envelope (`{id, result}` or `{id, error}`).
    Response,
    /// A pushed event (`{topic, sequence, payload}`).
    Event,
}

/// The wire-level union of the three `v1` protocol shapes. See the module
/// docs for the untagged-disambiguation law.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Message {
    /// See [`Envelope`].
    Request(Envelope),
    /// See [`Response`].
    Response(Response),
    /// See [`Event`].
    Event(Event),
}

impl Message {
    /// Returns which of the three wire shapes this message is.
    #[must_use]
    pub fn kind(&self) -> MessageKind {
        match self {
            Message::Request(_) => MessageKind::Request,
            Message::Response(_) => MessageKind::Response,
            Message::Event(_) => MessageKind::Event,
        }
    }

    /// Borrows the inner [`Envelope`], if this is a request.
    #[must_use]
    pub fn as_request(&self) -> Option<&Envelope> {
        match self {
            Message::Request(envelope) => Some(envelope),
            Message::Response(_) | Message::Event(_) => None,
        }
    }

    /// Borrows the inner [`Response`], if this is a response.
    #[must_use]
    pub fn as_response(&self) -> Option<&Response> {
        match self {
            Message::Response(response) => Some(response),
            Message::Request(_) | Message::Event(_) => None,
        }
    }

    /// Borrows the inner [`Event`], if this is an event.
    #[must_use]
    pub fn as_event(&self) -> Option<&Event> {
        match self {
            Message::Event(event) => Some(event),
            Message::Request(_) | Message::Response(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Message, MessageKind};
    use crate::envelope::Envelope;
    use crate::event::Event;
    use crate::response::Response;

    #[test]
    fn request_shape_decodes_to_request_kind() {
        let message: Message =
            serde_json::from_str(r#"{"id": 1, "method": "ping", "params": null}"#)
                .expect("decodes");
        assert_eq!(message.kind(), MessageKind::Request);
        assert!(message.as_request().is_some());
        assert!(message.as_response().is_none());
        assert!(message.as_event().is_none());
    }

    #[test]
    fn request_shape_without_params_still_decodes() {
        let message: Message =
            serde_json::from_str(r#"{"id": 1, "method": "ping"}"#).expect("decodes");
        assert_eq!(message.kind(), MessageKind::Request);
    }

    #[test]
    fn success_response_shape_decodes_to_response_kind() {
        let message: Message =
            serde_json::from_str(r#"{"id": 1, "result": {"ok": true}}"#).expect("decodes");
        assert_eq!(message.kind(), MessageKind::Response);
        let response = message.as_response().expect("response");
        assert!(response.is_success());
    }

    #[test]
    fn failure_response_shape_decodes_to_response_kind() {
        let message: Message =
            serde_json::from_str(r#"{"id": 1, "error": {"code": -1, "message": "x"}}"#)
                .expect("decodes");
        assert_eq!(message.kind(), MessageKind::Response);
        let response = message.as_response().expect("response");
        assert!(response.is_failure());
    }

    #[test]
    fn event_shape_decodes_to_event_kind() {
        let message: Message = serde_json::from_str(
            r#"{"topic": "lattice://navigator", "sequence": 3, "payload": null}"#,
        )
        .expect("decodes");
        assert_eq!(message.kind(), MessageKind::Event);
        assert!(message.as_event().is_some());
        assert!(message.as_request().is_none());
    }

    #[test]
    fn malformed_shape_matching_none_is_rejected() {
        // No id, no method, no topic — matches none of the three shapes.
        let result: Result<Message, _> = serde_json::from_str(r#"{"unrelated": true}"#);
        assert!(result.is_err());
    }

    #[test]
    fn request_wrapped_in_message_round_trips() {
        let envelope = Envelope::new(1u64, "bay.list", json!(null)).expect("valid");
        let message = Message::Request(envelope.clone());
        let text = serde_json::to_string(&message).expect("serializes");
        let back: Message = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back.as_request(), Some(&envelope));
    }

    #[test]
    fn response_wrapped_in_message_round_trips() {
        let response = Response::success(1u64, json!(42));
        let message = Message::Response(response.clone());
        let text = serde_json::to_string(&message).expect("serializes");
        let back: Message = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back.as_response(), Some(&response));
    }

    #[test]
    fn event_wrapped_in_message_round_trips() {
        let event = Event::new("t", 1, json!(null));
        let message = Message::Event(event.clone());
        let text = serde_json::to_string(&message).expect("serializes");
        let back: Message = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back.as_event(), Some(&event));
    }

    #[test]
    fn kind_variants_are_pairwise_distinct() {
        assert_ne!(MessageKind::Request, MessageKind::Response);
        assert_ne!(MessageKind::Response, MessageKind::Event);
        assert_ne!(MessageKind::Request, MessageKind::Event);
    }
}
