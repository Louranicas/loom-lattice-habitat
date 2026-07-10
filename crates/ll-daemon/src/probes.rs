//! READ-ONLY, path-map-aware service health probing (`DESIGN_P1.md` §1
//! honest-probes law): "dead/absent service ⇒ frame carries
//! `state:"degraded"|"down"` + last-good `age_ms` — NEVER fabricated
//! green; ... ME health = `/api/health`; RM = TSV not JSON; probe
//! transport = the daemon's path-map-aware prober (T1.1), never `curl
//! -sf`."
//!
//! This module never shells out (no `curl`, no `Command`) — probing is a
//! small dependency-free HTTP/1.1 GET over `std::net`, behind the
//! [`Transport`] trait so classification logic is testable against fixture
//! servers/mocks and never against a live habitat service.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::Value;

/// Maximum complete HTTP response accepted from a health endpoint.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024;

/// The health of one external service, as directly observed by a probe.
///
/// Distinct from [`crate::topics::FrameState`]: this is the raw read of one
/// service's health endpoint, not a daemon topic's delivery/freshness
/// state (a topic frame may aggregate several `ServiceState`s, e.g.
/// `fleet_vitals`'s 16-service dot row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// HTTP 200 and the body parsed as a well-formed, healthy response in
    /// the service's expected format.
    Healthy,
    /// HTTP 200 but the body did not parse as expected, or the service's
    /// own payload reported an unhealthy condition.
    Degraded,
    /// Connection failed, timed out, or the service returned a non-200
    /// status.
    Down,
}

impl ServiceState {
    /// Returns the honest-probes-law wire name (`"degraded"`/`"down"` per
    /// the law's exact wording; `"healthy"` for the clear/positive case).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            ServiceState::Healthy => "healthy",
            ServiceState::Degraded => "degraded",
            ServiceState::Down => "down",
        }
    }
}

/// The health-response body format a service's endpoint uses — the
/// path-map's second axis alongside the URL path itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthFormat {
    /// A JSON object body (the default habitat convention).
    Json,
    /// A tab-separated-values body (Reasoning Memory's convention — "RM =
    /// TSV not JSON", never parsed as JSON).
    Tsv,
}

/// One row of the probe path-map: which host/port/path/format combination
/// answers a named service's health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceProfile {
    /// Short service identifier, e.g. `"maintenance-engine"`.
    pub id: &'static str,
    /// Probe host (loopback for every habitat service).
    pub host: &'static str,
    /// Probe TCP port.
    pub port: u16,
    /// The service-specific health path (path-map-aware: not every service
    /// uses `/health`).
    pub health_path: &'static str,
    /// The body format the health path answers with.
    pub format: HealthFormat,
}

/// The path-map: known habitat services this daemon is permitted to probe
/// (read-only; grounded in `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md`
/// §12's bridge list and `DESIGN_P1.md` §1's ME/RM path-map callouts).
pub const SERVICE_PROFILES: &[ServiceProfile] = &[
    ServiceProfile {
        id: "maintenance-engine",
        host: "127.0.0.1",
        port: 8180,
        health_path: "/api/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "reasoning-memory",
        host: "127.0.0.1",
        port: 8130,
        health_path: "/health",
        // The memory API's read/write records are TSV, but its /health
        // endpoint is a JSON object with an explicit status field.
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "orac-sidecar",
        host: "127.0.0.1",
        port: 8133,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "pane-vortex-v2",
        host: "127.0.0.1",
        port: 8132,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "synthex-v2",
        host: "127.0.0.1",
        port: 8092,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "wfe",
        host: "127.0.0.1",
        port: 8142,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "wfe2",
        host: "127.0.0.1",
        port: 8143,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "lcm",
        host: "127.0.0.1",
        port: 8200,
        health_path: "/health",
        format: HealthFormat::Json,
    },
    ServiceProfile {
        id: "tierwright",
        host: "127.0.0.1",
        port: 8201,
        health_path: "/health",
        format: HealthFormat::Json,
    },
];

/// Looks up a [`ServiceProfile`] by its short id.
#[must_use]
pub fn find_service(id: &str) -> Option<&'static ServiceProfile> {
    SERVICE_PROFILES.iter().find(|profile| profile.id == id)
}

/// A raw HTTP response: status code + body, nothing else (headers are
/// discarded — the probe only needs status + body to classify health).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The HTTP status code (e.g. `200`, `503`).
    pub status: u16,
    /// The response body, decoded lossily as UTF-8.
    pub body: String,
}

/// A probe transport failure — connection, IO, or malformed-response error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The TCP connection could not be established (refused, unreachable,
    /// DNS/address resolution failure, or connect timeout).
    Connect(String),
    /// The connection was established but a subsequent read/write failed
    /// (including a read timeout past the deadline).
    Io(String),
    /// The bytes received did not parse as a well-formed HTTP response.
    Malformed(String),
}

impl core::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProbeError::Connect(reason) => write!(f, "probe connect failed: {reason}"),
            ProbeError::Io(reason) => write!(f, "probe io failed: {reason}"),
            ProbeError::Malformed(reason) => write!(f, "malformed http response: {reason}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Abstracts "fetch this health path" so classification logic can be tested
/// against fixtures/mocks without ever reaching a live habitat service.
pub trait Transport {
    /// Performs a GET against `host:port/path`, bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// Returns a [`ProbeError`] on connect failure, IO failure, or a
    /// malformed response.
    fn get(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
    ) -> Result<HttpResponse, ProbeError>;
}

/// The real transport: a minimal, dependency-free HTTP/1.1 GET over
/// `std::net::TcpStream`. No external HTTP client crate — the entire
/// request/response handling is ~30 lines of std-only code, kept auditable.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpTransport;

impl Transport for TcpTransport {
    fn get(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
    ) -> Result<HttpResponse, ProbeError> {
        if host.is_empty() || host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(ProbeError::Malformed("host contains whitespace or control characters".to_owned()));
        }
        if !matches!(host, "localhost" | "127.0.0.1") {
            return Err(ProbeError::Malformed("habitat probes are restricted to loopback hosts".to_owned()));
        }
        if port == 0 {
            return Err(ProbeError::Malformed("probe port must be nonzero".to_owned()));
        }
        if !path.starts_with('/') || path.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(ProbeError::Malformed("path must be absolute and contain no whitespace or control characters".to_owned()));
        }
        let address = format!("{host}:{port}");
        let mut addresses = address
            .to_socket_addrs()
            .map_err(|err| ProbeError::Connect(err.to_string()))?;
        let socket_addr = addresses
            .next()
            .ok_or_else(|| ProbeError::Connect(format!("no address resolved for '{address}'")))?;
        let mut stream = TcpStream::connect_timeout(&socket_addr, timeout)
            .map_err(|err| ProbeError::Connect(err.to_string()))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| ProbeError::Io(err.to_string()))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| ProbeError::Io(err.to_string()))?;
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: lattice-daemon-prober/1\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|err| ProbeError::Io(err.to_string()))?;
        let mut raw = Vec::with_capacity(MAX_HTTP_RESPONSE_BYTES.min(8192));
        stream
            .take(u64::try_from(MAX_HTTP_RESPONSE_BYTES).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| ProbeError::Io(err.to_string()))?;
        if raw.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(ProbeError::Malformed(format!(
                "response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes"
            )));
        }
        parse_http_response(&raw)
    }
}

/// Parses a raw HTTP/1.x response into a [`HttpResponse`].
///
/// # Errors
///
/// Returns [`ProbeError::Malformed`] if `raw` has no status line, no status
/// code token, or a non-numeric status code.
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, ProbeError> {
    let text = String::from_utf8_lossy(raw);
    let mut sections = text.splitn(2, "\r\n\r\n");
    let head = sections
        .next()
        .ok_or_else(|| ProbeError::Malformed("empty response".to_owned()))?;
    let body = sections
        .next()
        .ok_or_else(|| ProbeError::Malformed("missing header terminator".to_owned()))?
        .to_owned();
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| ProbeError::Malformed("missing status line".to_owned()))?;
    let mut tokens = status_line.split_whitespace();
    let http_version = tokens
        .next()
        .ok_or_else(|| ProbeError::Malformed("missing HTTP version".to_owned()))?;
    if !matches!(http_version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(ProbeError::Malformed(format!("unsupported HTTP version '{http_version}'")));
    }
    let status_token = tokens
        .next()
        .ok_or_else(|| ProbeError::Malformed(format!("no status code in '{status_line}'")))?;
    let status: u16 = status_token
        .parse()
        .map_err(|_err| ProbeError::Malformed(format!("invalid status code '{status_token}'")))?;
    if !(100..=599).contains(&status) {
        return Err(ProbeError::Malformed(format!("status code '{status}' is outside HTTP range")));
    }
    Ok(HttpResponse { status, body })
}

/// The outcome of probing one service: the honest-degraded classification
/// plus an explanatory message and (when measurable) round-trip latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// The service id probed.
    pub service: &'static str,
    /// The honest-degraded classification (never fabricated healthy).
    pub state: ServiceState,
    /// A short human-readable explanation, present whenever `state` is not
    /// [`ServiceState::Healthy`].
    pub message: Option<String>,
    /// Round-trip latency in milliseconds, present only when a response
    /// (of any status) was actually received.
    pub latency_ms: Option<u64>,
}

fn classify_json(body: &str) -> (ServiceState, Option<String>) {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(map)) => {
            // Probe-honesty law (SHO P1 finding): only an EXPLICITLY healthy
            // vocabulary may render green. Unknown status strings classify
            // Degraded-with-message rather than silently green, and a
            // string-typed "healthy" field ("false"/"true") is honored.
            const HEALTHY_WORDS: [&str; 4] = ["healthy", "ok", "up", "running"];
            const UNHEALTHY_WORDS: [&str; 6] =
                ["down", "error", "degraded", "unhealthy", "critical", "failed"];
            let status_word = map.get("status").or_else(|| map.get("state")).and_then(Value::as_str);
            let reports_down = status_word
                .is_some_and(|s| UNHEALTHY_WORDS.iter().any(|w| s.eq_ignore_ascii_case(w)));
            let unknown_status = status_word.is_some_and(|s| {
                !UNHEALTHY_WORDS.iter().any(|w| s.eq_ignore_ascii_case(w))
                    && !HEALTHY_WORDS.iter().any(|w| s.eq_ignore_ascii_case(w))
            });
            let healthy_flag = match map.get("healthy") {
                Some(Value::Bool(flag)) => Some(*flag),
                Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => Some(true),
                Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => Some(false),
                Some(_) | None => None,
            };
            let reports_unhealthy_flag = match map.get("healthy") {
                Some(Value::Bool(flag)) => !flag,
                Some(Value::String(s)) => s.eq_ignore_ascii_case("false"),
                _ => false,
            };
            if reports_down || reports_unhealthy_flag {
                (
                    ServiceState::Degraded,
                    Some("service body reports an unhealthy condition".to_owned()),
                )
            } else if unknown_status || (map.contains_key("healthy") && healthy_flag.is_none()) {
                (
                    ServiceState::Degraded,
                    Some("unrecognized health vocabulary — refusing to render green".to_owned()),
                )
            } else if status_word.is_some_and(|status| {
                HEALTHY_WORDS.iter().any(|word| status.eq_ignore_ascii_case(word))
            }) || healthy_flag == Some(true)
            {
                (ServiceState::Healthy, None)
            } else {
                (
                    ServiceState::Degraded,
                    Some("health body contains no explicit healthy signal".to_owned()),
                )
            }
        }
        Ok(_) => (
            ServiceState::Degraded,
            Some("health body was not a JSON object".to_owned()),
        ),
        Err(err) => (
            ServiceState::Degraded,
            Some(format!("invalid JSON health body: {err}")),
        ),
    }
}

fn classify_tsv(body: &str) -> (ServiceState, Option<String>) {
    // Probe-honesty law (SHO P1 finding): a TSV row that itself carries an
    // unhealthy word (e.g. "status\tdown") must NOT render green just for
    // being well-formed TSV.
    const UNHEALTHY_WORDS: [&str; 6] =
        ["down", "error", "degraded", "unhealthy", "critical", "failed"];
    const HEALTHY_WORDS: [&str; 4] = ["healthy", "ok", "up", "running"];
    let mut has_data_row = false;
    let mut has_healthy_field = false;
    for line in body.lines() {
        if line.trim().is_empty() || !line.contains('\t') {
            continue;
        }
        has_data_row = true;
        let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
        if fields.iter().any(|field| {
            UNHEALTHY_WORDS.iter().any(|word| field.eq_ignore_ascii_case(word))
        }) {
            return (
                ServiceState::Degraded,
                Some("TSV health body carries an unhealthy field".to_owned()),
            );
        }
        has_healthy_field |= fields.iter().any(|field| {
            HEALTHY_WORDS.iter().any(|word| field.eq_ignore_ascii_case(word))
        });
    }
    if has_data_row && has_healthy_field {
        (ServiceState::Healthy, None)
    } else {
        (
            ServiceState::Degraded,
            Some("TSV health body contains no explicit healthy field".to_owned()),
        )
    }
}

/// Probes one service through `transport`, applying the path-map-aware
/// health path/format and the honest-degraded classification law: a non-200
/// status is always [`ServiceState::Down`]; a 200 with an unparsable or
/// unhealthy-reporting body is [`ServiceState::Degraded`] — never silently
/// promoted to [`ServiceState::Healthy`]; a transport failure (dead/absent
/// service) is always [`ServiceState::Down`].
#[must_use]
pub fn probe_service(
    transport: &dyn Transport,
    profile: &ServiceProfile,
    timeout: Duration,
) -> ProbeOutcome {
    let started = Instant::now();
    match transport.get(profile.host, profile.port, profile.health_path, timeout) {
        Ok(response) if response.status == 200 => {
            let (state, message) = match profile.format {
                HealthFormat::Json => classify_json(&response.body),
                HealthFormat::Tsv => classify_tsv(&response.body),
            };
            let latency_ms = u64::try_from(started.elapsed().as_millis()).ok();
            ProbeOutcome {
                service: profile.id,
                state,
                message,
                latency_ms,
            }
        }
        Ok(response) => ProbeOutcome {
            service: profile.id,
            state: ServiceState::Down,
            message: Some(format!("http status {}", response.status)),
            latency_ms: u64::try_from(started.elapsed().as_millis()).ok(),
        },
        Err(err) => ProbeOutcome {
            service: profile.id,
            state: ServiceState::Down,
            message: Some(err.to_string()),
            latency_ms: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify_json, classify_tsv, find_service, parse_http_response, probe_service,
        HealthFormat, HttpResponse, ProbeError, ServiceProfile, ServiceState, TcpTransport, Transport,
        SERVICE_PROFILES,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::thread;
    use std::time::Duration;

    static NEXT_PORT_HINT: AtomicU16 = AtomicU16::new(0);

    fn bind_ephemeral() -> TcpListener {
        // Bind on port 0: the OS assigns a free ephemeral port. The counter
        // is unused beyond documenting call order for readers; binding
        // itself is what guarantees no collision with a parallel test.
        let _ = NEXT_PORT_HINT.fetch_add(1, Ordering::Relaxed);
        TcpListener::bind(("127.0.0.1", 0)).expect("bind an ephemeral port")
    }

    // ── path-map ────────────────────────────────────────────────────────

    #[test]
    fn maintenance_engine_uses_api_health_path_json_format() {
        let profile = find_service("maintenance-engine").expect("registered");
        assert_eq!(profile.health_path, "/api/health");
        assert_eq!(profile.format, HealthFormat::Json);
        assert_eq!(profile.port, 8180);
    }

    #[test]
    fn reasoning_memory_health_uses_json_even_though_memory_records_are_tsv() {
        let profile = find_service("reasoning-memory").expect("registered");
        assert_eq!(profile.format, HealthFormat::Json);
        assert_eq!(profile.port, 8130);
    }

    #[test]
    fn generic_services_default_to_health_path_json_format() {
        for id in ["orac-sidecar", "pane-vortex-v2", "synthex-v2", "wfe", "wfe2", "lcm", "tierwright"] {
            let profile = find_service(id).unwrap_or_else(|| panic!("{id} must be registered"));
            assert_eq!(profile.health_path, "/health");
            assert_eq!(profile.format, HealthFormat::Json);
        }
    }

    #[test]
    fn find_service_returns_none_for_unknown_id() {
        assert!(find_service("not-a-real-service").is_none());
    }

    #[test]
    fn service_profiles_have_pairwise_unique_ids() {
        let mut ids: Vec<&str> = SERVICE_PROFILES.iter().map(|p| p.id).collect();
        let before = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), before);
    }

    #[test]
    fn service_profiles_have_pairwise_unique_ports() {
        let mut ports: Vec<u16> = SERVICE_PROFILES.iter().map(|p| p.port).collect();
        let before = ports.len();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), before);
    }

    // ── HTTP response parsing ──────────────────────────────────────────

    #[test]
    fn parse_http_response_extracts_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}";
        let response = parse_http_response(raw).expect("parses");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "{\"status\":\"ok\"}");
    }

    #[test]
    fn parse_http_response_handles_a_non_200_status() {
        let raw = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
        let response = parse_http_response(raw).expect("parses");
        assert_eq!(response.status, 503);
    }

    #[test]
    fn parse_http_response_handles_empty_body() {
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let response = parse_http_response(raw).expect("parses");
        assert_eq!(response.body, "");
    }

    #[test]
    fn parse_http_response_rejects_empty_input() {
        let err = parse_http_response(b"").expect_err("empty input is malformed");
        assert!(matches!(err, ProbeError::Malformed(_)));
    }

    #[test]
    fn parse_http_response_rejects_missing_status_code() {
        let err = parse_http_response(b"HTTP/1.1\r\n\r\n").expect_err("no status code");
        assert!(matches!(err, ProbeError::Malformed(_)));
    }

    #[test]
    fn parse_http_response_rejects_non_numeric_status_code() {
        let err = parse_http_response(b"HTTP/1.1 OK FINE\r\n\r\n").expect_err("non-numeric status");
        assert!(matches!(err, ProbeError::Malformed(_)));
    }

    // ── classification ──────────────────────────────────────────────────

    #[test]
    fn classify_json_healthy_object_is_healthy() {
        let (state, message) = classify_json(r#"{"status":"ok"}"#);
        assert_eq!(state, ServiceState::Healthy);
        assert!(message.is_none());
    }

    #[test]
    fn classify_json_status_down_is_degraded_never_healthy() {
        let (state, _) = classify_json(r#"{"status":"down"}"#);
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_json_status_error_is_degraded() {
        let (state, _) = classify_json(r#"{"status":"error"}"#);
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_json_healthy_false_flag_is_degraded() {
        let (state, _) = classify_json(r#"{"healthy":false}"#);
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_json_malformed_body_is_degraded_never_healthy() {
        let (state, message) = classify_json("not json at all {{{");
        assert_eq!(state, ServiceState::Degraded);
        assert!(message.is_some());
    }

    #[test]
    fn classify_json_non_object_body_is_degraded() {
        let (state, _) = classify_json("[1,2,3]");
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_json_empty_object_is_degraded_without_an_explicit_signal() {
        let (state, message) = classify_json("{}");
        assert_eq!(state, ServiceState::Degraded);
        assert!(message.is_some());
    }

    #[test]
    fn classify_tsv_generic_tab_separated_row_is_not_enough_to_claim_healthy() {
        let (state, _) = classify_tsv("key\tvalue\nfoo\tbar\n");
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_tsv_empty_body_is_degraded_never_healthy() {
        let (state, message) = classify_tsv("");
        assert_eq!(state, ServiceState::Degraded);
        assert!(message.is_some());
    }

    #[test]
    fn classify_tsv_body_without_tabs_is_degraded() {
        let (state, _) = classify_tsv("just plain text\nno tabs here\n");
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_tsv_whitespace_only_body_with_no_tab_character_is_degraded() {
        let (state, _) = classify_tsv("   \n   \n   ");
        assert_eq!(state, ServiceState::Degraded);
    }

    // ── end-to-end probe_service against fixture TCP servers ───────────

    struct RealTransportFixture;
    impl Transport for RealTransportFixture {
        fn get(
            &self,
            host: &str,
            port: u16,
            path: &str,
            timeout: Duration,
        ) -> Result<HttpResponse, ProbeError> {
            super::TcpTransport.get(host, port, path, timeout)
        }
    }

    fn spawn_fixture(response: &'static str) -> u16 {
        let listener = bind_ephemeral();
        let port = listener.local_addr().expect("local addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn probe_service_healthy_json_fixture_classifies_healthy() {
        let port = spawn_fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}");
        let profile = ServiceProfile {
            id: "fixture",
            host: "127.0.0.1",
            port,
            health_path: "/api/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(500));
        assert_eq!(outcome.state, ServiceState::Healthy);
        assert!(outcome.latency_ms.is_some());
    }

    #[test]
    fn probe_service_tsv_fixture_classifies_healthy() {
        let port = spawn_fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstatus\tok\n");
        let profile = ServiceProfile {
            id: "fixture-rm",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Tsv,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(500));
        assert_eq!(outcome.state, ServiceState::Healthy);
    }

    #[test]
    fn probe_service_non_200_fixture_classifies_down_never_green() {
        let port = spawn_fixture("HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n");
        let profile = ServiceProfile {
            id: "fixture-500",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(500));
        assert_eq!(outcome.state, ServiceState::Down);
        assert!(outcome.message.is_some());
    }

    #[test]
    fn probe_service_dead_service_classifies_down_never_fabricated_healthy() {
        // Bind then immediately drop the listener: the OS refuses the next
        // connection attempt to that port (nothing is listening), the
        // deterministic "dead/absent service" fixture — no timing races.
        let listener = bind_ephemeral();
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let profile = ServiceProfile {
            id: "fixture-dead",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(300));
        assert_eq!(outcome.state, ServiceState::Down);
        assert!(outcome.latency_ms.is_none());
    }

    #[test]
    fn probe_service_malformed_json_body_is_degraded_not_healthy() {
        let port = spawn_fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nnot json{{{");
        let profile = ServiceProfile {
            id: "fixture-malformed",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(500));
        assert_eq!(outcome.state, ServiceState::Degraded);
    }

    #[test]
    fn probe_service_slow_fixture_times_out_to_down() {
        let listener = bind_ephemeral();
        let port = listener.local_addr().expect("local addr").port();
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                // Hold the connection open past the client's read timeout
                // without ever writing a response.
                thread::sleep(Duration::from_millis(400));
                drop(stream);
            }
        });
        let profile = ServiceProfile {
            id: "fixture-slow",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(100));
        assert_eq!(outcome.state, ServiceState::Down);
    }

    #[test]
    fn probe_service_reports_down_status_json_flag_as_degraded_when_reachable() {
        let port = spawn_fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"status\":\"down\"}");
        let profile = ServiceProfile {
            id: "fixture-selfreports-down",
            host: "127.0.0.1",
            port,
            health_path: "/health",
            format: HealthFormat::Json,
        };
        let outcome = probe_service(&RealTransportFixture, &profile, Duration::from_millis(500));
        // Reachable + self-reporting unhealthy is Degraded, distinct from
        // Down (Down means the daemon could not even confirm liveness).
        assert_eq!(outcome.state, ServiceState::Degraded);
    }

    #[test]
    fn service_state_wire_names_are_stable() {
        assert_eq!(ServiceState::Healthy.wire_name(), "healthy");
        assert_eq!(ServiceState::Degraded.wire_name(), "degraded");
        assert_eq!(ServiceState::Down.wire_name(), "down");
    }

    #[test]
    fn probe_error_display_messages_are_stable() {
        assert_eq!(
            ProbeError::Connect("refused".to_owned()).to_string(),
            "probe connect failed: refused"
        );
        assert_eq!(ProbeError::Io("broken pipe".to_owned()).to_string(), "probe io failed: broken pipe");
        assert_eq!(
            ProbeError::Malformed("bad".to_owned()).to_string(),
            "malformed http response: bad"
        );
    }

    #[test]
    fn tcp_transport_get_against_a_real_fixture_round_trips() {
        let port = spawn_fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npong");
        let response = super::TcpTransport
            .get("127.0.0.1", port, "/health", Duration::from_millis(500))
            .expect("connects");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "pong");
    }

    #[test]
    fn tcp_transport_get_against_dead_port_returns_connect_error() {
        let listener = bind_ephemeral();
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let err = super::TcpTransport
            .get("127.0.0.1", port, "/health", Duration::from_millis(300))
            .expect_err("nothing listening");
        assert!(matches!(err, ProbeError::Connect(_)));
    }

    #[test]
    fn tcp_stream_smoke_uses_std_net_directly() {
        // Confirms the fixture harness itself (TcpStream/TcpListener) is
        // usable in this test binary independent of our probe code.
        let listener = bind_ephemeral();
        let port = listener.local_addr().expect("local addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nok");
            }
        });
        let mut stream =
            TcpStream::connect(("127.0.0.1", port)).expect("connects to our own fixture");
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
        assert!(String::from_utf8_lossy(&buf).contains("200 OK"));
    }

    // ── S1009359 probe-honesty regressions (SHO P1 MEDIUM finding) ──────

    #[test]
    fn classify_json_degraded_status_word_never_renders_green() {
        for word in ["degraded", "DEGRADED", "unhealthy", "critical", "failed"] {
            let (state, msg) = classify_json(&format!(r#"{{"status":"{word}"}}"#));
            assert_eq!(state, ServiceState::Degraded, "status {word:?} must not be green");
            assert!(msg.is_some());
        }
    }

    #[test]
    fn classify_json_unknown_status_word_is_degraded_with_message() {
        let (state, msg) = classify_json(r#"{"status":"weird-new-word"}"#);
        assert_eq!(state, ServiceState::Degraded);
        assert!(msg.unwrap().contains("unrecognized health vocabulary"));
    }

    #[test]
    fn classify_json_without_an_explicit_health_signal_is_degraded() {
        for body in ["{}", r#"{"version":"1"}"#, r#"{"healthy":"maybe"}"#] {
            let (state, message) = classify_json(body);
            assert_eq!(state, ServiceState::Degraded);
            assert!(message.is_some());
        }
    }

    #[test]
    fn classify_json_explicit_healthy_vocabulary_is_green() {
        for word in ["healthy", "ok", "UP", "running"] {
            let (state, msg) = classify_json(&format!(r#"{{"status":"{word}"}}"#));
            assert_eq!(state, ServiceState::Healthy, "status {word:?} should be green");
            assert!(msg.is_none());
        }
    }

    #[test]
    fn classify_json_string_typed_healthy_false_is_degraded() {
        let (state, _) = classify_json(r#"{"healthy":"false"}"#);
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_json_state_key_is_honored_like_status() {
        let (state, _) = classify_json(r#"{"state":"degraded"}"#);
        assert_eq!(state, ServiceState::Degraded);
    }

    #[test]
    fn classify_tsv_unhealthy_field_never_renders_green() {
        let (state, msg) = classify_tsv("status\tdown\n");
        assert_eq!(state, ServiceState::Degraded);
        assert!(msg.unwrap().contains("unhealthy field"));
        let (state2, _) = classify_tsv("svc\tERROR\n");
        assert_eq!(state2, ServiceState::Degraded);
    }

    #[test]
    fn classify_tsv_wellformed_healthy_rows_stay_green() {
        let (state, msg) = classify_tsv("status\tok\ncount\t42\n");
        assert_eq!(state, ServiceState::Healthy);
        assert!(msg.is_none());
    }

    #[test]
    fn classify_tsv_generic_rows_do_not_imply_health() {
        let (state, message) = classify_tsv("version\t1\ncount\t42\n");
        assert_eq!(state, ServiceState::Degraded);
        assert!(message.is_some());
    }

    #[test]
    fn tcp_transport_refuses_non_loopback_and_zero_port_before_connecting() {
        let transport = TcpTransport;
        assert!(matches!(
            transport.get("example.com", 80, "/health", Duration::from_millis(1)),
            Err(ProbeError::Malformed(_))
        ));
        assert!(matches!(
            transport.get("127.0.0.1", 0, "/health", Duration::from_millis(1)),
            Err(ProbeError::Malformed(_))
        ));
    }
}
