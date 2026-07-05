//! Wire protocol version negotiation.
//!
//! `v1` is a single-version protocol at genesis: the socket door negotiates
//! by exact match against [`PROTOCOL_VERSION`] (see
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §4, control surface item
//! 1 — "`PROTOCOL_VERSION` negotiated"). Multi-version tolerance is a later
//! amendment, not invented here.

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, CODE_INVALID_REQUEST};

/// The wire protocol version implemented by this build of `ll-protocol`.
pub const PROTOCOL_VERSION: u32 = 1;

/// A negotiated (or offered) protocol version.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct ProtocolVersion(pub u32);

impl ProtocolVersion {
    /// The version this build negotiates as its own.
    pub const CURRENT: ProtocolVersion = ProtocolVersion(PROTOCOL_VERSION);

    /// Returns `true` if `self` and `other` name the same version. `v1` is a
    /// single-version protocol: compatibility is exact-match only (no
    /// forward/backward tolerance).
    #[must_use]
    pub fn is_compatible(&self, other: &ProtocolVersion) -> bool {
        self.0 == other.0
    }

    /// Negotiates a peer-offered version against
    /// [`ProtocolVersion::CURRENT`].
    ///
    /// # Errors
    ///
    /// Returns a [`CODE_INVALID_REQUEST`]-coded [`ProtocolError`] carrying
    /// both the offered and current versions in `data` when they differ.
    pub fn negotiate(offered: u32) -> Result<ProtocolVersion, ProtocolError> {
        let offered = ProtocolVersion(offered);
        if offered.is_compatible(&ProtocolVersion::CURRENT) {
            Ok(offered)
        } else {
            Err(ProtocolError::with_data(
                CODE_INVALID_REQUEST,
                "unsupported protocol version",
                serde_json::json!({
                    "offered": offered.0,
                    "current": ProtocolVersion::CURRENT.0,
                }),
            ))
        }
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

impl From<u32> for ProtocolVersion {
    fn from(value: u32) -> Self {
        ProtocolVersion(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{ProtocolVersion, CODE_INVALID_REQUEST, PROTOCOL_VERSION};

    #[test]
    fn protocol_version_constant_is_one() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }

    #[test]
    fn current_wraps_the_protocol_version_constant() {
        assert_eq!(ProtocolVersion::CURRENT, ProtocolVersion(PROTOCOL_VERSION));
    }

    #[test]
    fn is_compatible_true_for_equal_versions() {
        assert!(ProtocolVersion(1).is_compatible(&ProtocolVersion(1)));
    }

    #[test]
    fn is_compatible_false_for_different_versions() {
        assert!(!ProtocolVersion(1).is_compatible(&ProtocolVersion(2)));
    }

    #[test]
    fn negotiate_accepts_the_current_version() {
        let negotiated = ProtocolVersion::negotiate(1).expect("v1 offered");
        assert_eq!(negotiated, ProtocolVersion::CURRENT);
    }

    #[test]
    fn negotiate_rejects_a_future_version() {
        let err = ProtocolVersion::negotiate(2).unwrap_err();
        assert_eq!(err.code, CODE_INVALID_REQUEST);
        assert_eq!(err.data.as_ref().and_then(|d| d.get("offered")), Some(&serde_json::json!(2)));
    }

    #[test]
    fn negotiate_rejects_version_zero() {
        let err = ProtocolVersion::negotiate(0).unwrap_err();
        assert_eq!(err.code, CODE_INVALID_REQUEST);
    }

    #[test]
    fn negotiate_error_reports_current_version() {
        let err = ProtocolVersion::negotiate(99).unwrap_err();
        assert_eq!(
            err.data.as_ref().and_then(|d| d.get("current")),
            Some(&serde_json::json!(PROTOCOL_VERSION))
        );
    }

    #[test]
    fn from_u32_builds_a_protocol_version() {
        let version: ProtocolVersion = 7u32.into();
        assert_eq!(version, ProtocolVersion(7));
    }

    #[test]
    fn display_formats_as_v_prefixed_number() {
        assert_eq!(ProtocolVersion(1).to_string(), "v1");
    }

    #[test]
    fn serializes_as_a_bare_json_number() {
        let json = serde_json::to_string(&ProtocolVersion(1)).expect("serializes");
        assert_eq!(json, "1");
    }

    #[test]
    fn deserializes_from_a_bare_json_number() {
        let version: ProtocolVersion = serde_json::from_str("1").expect("deserializes");
        assert_eq!(version, ProtocolVersion(1));
    }

    #[test]
    fn ordering_follows_the_numeric_value() {
        assert!(ProtocolVersion(1) < ProtocolVersion(2));
    }
}
