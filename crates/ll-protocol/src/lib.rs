//! `ll-protocol` — versioned request/response/event schema
//! (`PROTOCOL_VERSION`), schemars JSON-Schema export, drift-failing
//! artifact test. Boundary: no business logic.
//!
//! LL-GENESIS-20260705 · P0 (T0.4 fiber). Census: canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). Wire shapes and
//! boundary laws per `specs/ARCHITECTURE_CRATES.md` §1/§4 and
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §3b/§4 (control surface:
//! socket door `{id,method,params}` envelope, `PROTOCOL_VERSION`
//! negotiated, schema exported to `docs/api/lattice-api.schema.json`).
//!
//! # Wire shapes (`v1`)
//!
//! - [`Envelope`] — request: `{id, method, params}`.
//! - [`Response`] — reply: `{id, result}` on success, `{id, error}` on
//!   failure.
//! - [`Event`] — pushed notification: `{topic, sequence, payload}`.
//! - [`Message`] — the untagged wire-level union of the three above; see
//!   its module docs for the disambiguation law.
//!
//! # Cross-crate boundary (P0 fiber ownership)
//!
//! This crate does **not** depend on `ll-core` at genesis: per
//! `DESIGN_P0.md`'s cross-fiber contract, a fiber whose upstream crate has
//! not yet landed its real implementation uses its own module-local types
//! rather than adding a cross-crate dependency out of DAG build order.
//! [`MessageId`] is `ll-protocol`'s own correlation-id type for this
//! reason — it is not `ll-core`'s `ReceiptId`/`SeatId` family.
#![forbid(unsafe_code)]

mod envelope;
mod error;
mod event;
mod id;
mod message;
mod methods;
mod response;
mod schema;
mod version;

pub use envelope::{validate_method_name, Envelope, MethodNameError};
pub use error::{
    ProtocolError, CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST,
    CODE_METHOD_NOT_FOUND, CODE_PARSE_ERROR,
};
pub use event::Event;
pub use id::MessageId;
pub use message::{Message, MessageKind};
pub use methods::*;
pub use response::{Response, ResponseOutcome};
pub use schema::{
    artifact_path, compare_against_artifact, generate_schema_document, write_schema_document,
    SchemaDriftError, SCHEMA_ARTIFACT_RELATIVE_PATH, SCHEMA_UPDATE_ENV_VAR,
};
pub use version::{ProtocolVersion, PROTOCOL_VERSION};

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Envelope, Event, Message, ProtocolError, Response, PROTOCOL_VERSION};

    #[test]
    fn crate_re_exports_the_wire_shapes_at_the_root() {
        // Exercises the public re-export surface end-to-end: build one of
        // each shape using only `crate::` (== `ll_protocol::`) paths.
        let envelope = Envelope::new(1u64, "ping", json!(null)).expect("valid method");
        let response = Response::success(1u64, json!({"ok": true}));
        let event = Event::new("t", 1, json!(null));
        let error = ProtocolError::new(-1, "x");

        assert_eq!(
            Message::Request(envelope).kind(),
            super::MessageKind::Request
        );
        assert_eq!(
            Message::Response(response).kind(),
            super::MessageKind::Response
        );
        assert_eq!(Message::Event(event).kind(), super::MessageKind::Event);
        assert_eq!(error.code, -1);
    }

    #[test]
    fn protocol_version_is_reachable_from_the_crate_root() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
