//! `BridgeUrl` — a parse-validated bridge URL, designing out the raw
//! `host:port` config trap (ORAC BUG-033) at construction rather than
//! re-validating ad hoc at every call site (mirrors `ll-core::ids`'
//! "validate once" convention).
//!
//! # Frozen shared contract (D4)
//!
//! T4.3's typed bridge clients ([`super::probe`], T4.3's own write lease)
//! construct every bridge endpoint through [`BridgeUrl::parse`] rather than
//! storing a bare string — a URL missing its `http://`/`https://` scheme,
//! or with an empty host, is rejected before it can ever reach a probe.

/// A validated bridge base URL (`scheme://host[:port]`, with an optional
/// path suffix already stripped for the purpose of validation — this type
/// does not itself append `BridgeId::health_path`; callers compose the two).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeUrl(String);

/// A [`BridgeUrl::parse`] validation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeUrlError {
    /// The input was empty or whitespace-only.
    #[error("bridge url must not be empty")]
    Empty,
    /// The input was missing an explicit `http://`/`https://` scheme — the
    /// raw `host:port` trap (ORAC BUG-033) this type designs out.
    #[error("bridge url '{0}' is missing an http/https scheme (raw host:port is the ORAC BUG-033 trap)")]
    MissingScheme(String),
    /// The input had a recognized scheme but an empty hostname
    /// (e.g. `"http://"`, `"http://:8133"`).
    #[error("bridge url '{0}' has an empty host")]
    EmptyHost(String),
    /// The URL contains whitespace, controls, credentials, query, fragment,
    /// or an otherwise ambiguous authority.
    #[error("bridge url '{0}' contains unsupported or ambiguous components")]
    UnsupportedComponents(String),
    /// Habitat bridges are local sidecars and may not target external hosts.
    #[error("bridge url '{0}' is not loopback-only")]
    NonLoopback(String),
    /// An explicit port was zero or not a valid `u16`.
    #[error("bridge url '{0}' has an invalid port")]
    InvalidPort(String),
}

impl BridgeUrl {
    /// Parses and validates a bridge base URL.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeUrlError::Empty`] if `raw` is blank,
    /// [`BridgeUrlError::MissingScheme`] if `raw` does not start with
    /// `http://` or `https://`, or [`BridgeUrlError::EmptyHost`] if the
    /// portion after the scheme has no hostname before the next `:`, `/`,
    /// or end of string.
    pub fn parse(raw: &str) -> Result<Self, BridgeUrlError> {
        if raw.trim().is_empty() {
            return Err(BridgeUrlError::Empty);
        }
        if raw != raw.trim() || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(BridgeUrlError::UnsupportedComponents(raw.to_string()));
        }
        let after_scheme = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .ok_or_else(|| BridgeUrlError::MissingScheme(raw.to_string()))?;
        if after_scheme.contains(['?', '#', '@']) {
            return Err(BridgeUrlError::UnsupportedComponents(raw.to_string()));
        }
        let host_and_port = after_scheme.split('/').next().unwrap_or_default();
        let (hostname, port) = if let Some(bracketed) = host_and_port.strip_prefix('[') {
            let Some(close) = bracketed.find(']') else {
                return Err(BridgeUrlError::UnsupportedComponents(raw.to_string()));
            };
            let hostname = &bracketed[..close];
            let suffix = &bracketed[close + 1..];
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .ok_or_else(|| BridgeUrlError::UnsupportedComponents(raw.to_string()))?,
                )
            };
            (hostname, port)
        } else {
            if host_and_port.matches(':').count() > 1 {
                return Err(BridgeUrlError::UnsupportedComponents(raw.to_string()));
            }
            host_and_port
                .split_once(':')
                .map_or((host_and_port, None), |(host, port)| (host, Some(port)))
        };
        if hostname.is_empty() {
            return Err(BridgeUrlError::EmptyHost(raw.to_string()));
        }
        if !matches!(hostname, "localhost" | "127.0.0.1" | "::1") {
            return Err(BridgeUrlError::NonLoopback(raw.to_string()));
        }
        if let Some(port) = port {
            if port.parse::<u16>().ok().as_ref().is_none_or(|port| *port == 0) {
                return Err(BridgeUrlError::InvalidPort(raw.to_string()));
            }
        }
        Ok(Self(raw.to_string()))
    }

    /// Returns this URL's full validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BridgeUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{BridgeUrl, BridgeUrlError};

    #[test]
    fn parses_a_minimal_http_url() {
        let url = BridgeUrl::parse("http://localhost:8133").expect("valid");
        assert_eq!(url.as_str(), "http://localhost:8133");
    }

    #[test]
    fn parses_an_https_url() {
        let url = BridgeUrl::parse("https://localhost").expect("valid");
        assert_eq!(url.as_str(), "https://localhost");
    }

    #[test]
    fn parses_a_url_with_a_path_suffix() {
        let url = BridgeUrl::parse("http://localhost:8180/api/health").expect("valid");
        assert_eq!(url.as_str(), "http://localhost:8180/api/health");
    }

    #[test]
    fn rejects_an_empty_string() {
        let err = BridgeUrl::parse("").expect_err("must fail");
        assert_eq!(err, BridgeUrlError::Empty);
    }

    #[test]
    fn rejects_a_whitespace_only_string() {
        let err = BridgeUrl::parse("   ").expect_err("must fail");
        assert_eq!(err, BridgeUrlError::Empty);
    }

    #[test]
    fn rejects_a_raw_host_colon_port_with_no_scheme() {
        // This is the exact ORAC BUG-033 shape this type designs out.
        let err = BridgeUrl::parse("localhost:8133").expect_err("must fail");
        assert_eq!(err, BridgeUrlError::MissingScheme("localhost:8133".to_string()));
    }

    #[test]
    fn rejects_a_bare_hostname_with_no_scheme() {
        let err = BridgeUrl::parse("localhost").expect_err("must fail");
        assert!(matches!(err, BridgeUrlError::MissingScheme(_)));
    }

    #[test]
    fn rejects_an_ftp_scheme() {
        let err = BridgeUrl::parse("ftp://localhost:8133").expect_err("must fail");
        assert!(matches!(err, BridgeUrlError::MissingScheme(_)));
    }

    #[test]
    fn rejects_http_scheme_with_empty_host() {
        let err = BridgeUrl::parse("http://").expect_err("must fail");
        assert_eq!(err, BridgeUrlError::EmptyHost("http://".to_string()));
    }

    #[test]
    fn rejects_http_scheme_with_only_a_port_and_no_host() {
        let err = BridgeUrl::parse("http://:8133").expect_err("must fail");
        assert_eq!(err, BridgeUrlError::EmptyHost("http://:8133".to_string()));
    }

    #[test]
    fn rejects_http_scheme_with_only_a_path_and_no_host() {
        let err = BridgeUrl::parse("http:///health").expect_err("must fail");
        assert!(matches!(err, BridgeUrlError::EmptyHost(_)));
    }

    #[test]
    fn accepts_ipv4_and_ipv6_loopback_urls() {
        assert!(BridgeUrl::parse("http://127.0.0.1:8133/health").is_ok());
        assert!(BridgeUrl::parse("http://[::1]:8133/health").is_ok());
    }

    #[test]
    fn rejects_external_hosts_credentials_queries_fragments_and_zero_ports() {
        let cases = [
            "http://example.com:8133",
            "http://user@localhost:8133",
            "http://localhost:8133?target=other",
            "http://localhost:8133/#fragment",
            "http://localhost:0",
        ];
        for raw in cases {
            assert!(BridgeUrl::parse(raw).is_err(), "{raw} must be refused");
        }
    }

    #[test]
    fn rejects_whitespace_and_control_character_injection() {
        for raw in [
            " http://localhost:8133",
            "http://localhost:8133 ",
            "http://localhost:8133/health\r\nHost: example.com",
        ] {
            assert!(BridgeUrl::parse(raw).is_err(), "{raw:?} must be refused");
        }
    }

    #[test]
    fn display_matches_as_str() {
        let url = BridgeUrl::parse("http://localhost:8092").expect("valid");
        assert_eq!(url.to_string(), "http://localhost:8092");
    }

    #[test]
    fn error_display_messages_are_non_empty_and_stable() {
        let variants = vec![
            BridgeUrlError::Empty,
            BridgeUrlError::MissingScheme("x".to_string()),
            BridgeUrlError::EmptyHost("http://".to_string()),
            BridgeUrlError::UnsupportedComponents("http://localhost?q=x".to_string()),
            BridgeUrlError::NonLoopback("http://example.com".to_string()),
            BridgeUrlError::InvalidPort("http://localhost:0".to_string()),
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn parse_is_deterministic() {
        let a = BridgeUrl::parse("http://localhost:8143");
        let b = BridgeUrl::parse("http://localhost:8143");
        assert_eq!(a, b);
    }

    #[test]
    fn every_bridge_default_port_parses_as_a_valid_localhost_url() {
        for bridge in crate::bridges::registry::BridgeId::ALL {
            let raw = format!("http://localhost:{}", bridge.default_port());
            assert!(BridgeUrl::parse(&raw).is_ok(), "bridge {bridge} default port url must parse");
        }
    }
}
