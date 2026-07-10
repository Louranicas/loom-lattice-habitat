//! T4.3's typed bridge clients + recorded-probe fixtures
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4).
//!
//! # T4.3 write lease
//!
//! This file wires one typed client ([`BridgeClient`]) per
//! [`super::registry::BridgeId`], constructing its endpoint through
//! [`super::url::BridgeUrl::parse`] (never a raw `format!("{host}:{port}")`
//! string — the ORAC BUG-033 trap [`super::url`] designs out **at
//! construction time, never at call time**) and driving
//! [`super::breaker::BreakerState`] through its `on_success`/`on_failure`/
//! `tick` transitions on real (or, in the hermetic lane, recorded-fixture,
//! R-7) probe outcomes. [`BridgeClient::persist`] projects the result into
//! `crate::blackboard::schema::ServiceHealthRow` and upserts it into a
//! [`crate::blackboard::BlackboardStore`] — composition, never
//! re-implementation, of T4.1's store.
//!
//! # Honesty law
//!
//! An absent/unreachable bridge, or a breaker anything other than fully
//! `Closed`, renders [`HealthState::Degraded`] — **never**
//! [`HealthState::Healthy`], ever. [`RecordedProbe`]'s exhausted-script
//! fallback is `Unreachable`, never a fabricated `Healthy` — a caller cannot
//! script a bridge into rendering green by simply running out of scripted
//! outcomes. No probe error is ever silently swallowed: every fallible step
//! in [`probe_over_tcp`] surfaces its error as a `String` reason inside
//! [`ProbeOutcome::Unreachable`], never a discarded `Result`.
//!
//! # Hermetic vs. live lane (R-7)
//!
//! [`RecordedProbe`] is this crate's record/replay fixture type — every
//! `#[cfg(test)]` in this crate and `tests/breakers.rs` drives
//! [`BridgeClient`] through [`RecordedProbe`] scripts, never through
//! [`HttpGetProbe`]'s real `std::net::TcpStream` path (which this crate does
//! carry, for the live lane, but exercises with zero live sockets opened
//! anywhere in this crate's own test suite — only its pure sub-helpers
//! ([`parse_host_port`]/[`parse_status_line`]) are unit-tested directly).

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::breaker::BreakerState;
use super::registry::BridgeId;
use super::url::{BridgeUrl, BridgeUrlError};
use crate::blackboard::{BlackboardStore, ServiceHealthRow};

/// The honest outcome of a single bridge probe attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The bridge answered within its timeout with a healthy signal.
    Healthy {
        /// How long the successful probe took, in milliseconds.
        latency_ms: u64,
    },
    /// The bridge did not answer healthily (timeout, connection refused,
    /// non-2xx status, malformed response, …) — the human-readable reason
    /// is always populated, never swallowed.
    Unreachable {
        /// Why this probe was treated as unreachable.
        reason: String,
    },
}

impl ProbeOutcome {
    /// Returns `true` if this outcome is [`Self::Healthy`].
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy { .. })
    }

    /// Returns `true` if this outcome is [`Self::Unreachable`].
    #[must_use]
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }
}

/// A bridge prober: given a bridge and its validated URL, returns the honest
/// outcome of one probe attempt. [`RecordedProbe`] is the hermetic (R-7)
/// implementation; [`HttpGetProbe`] is the dependency-free live implementation.
pub trait BridgeProbe {
    /// Probes `bridge` at `url`, returning the honest outcome.
    fn probe(&mut self, bridge: BridgeId, url: &BridgeUrl) -> ProbeOutcome;
}

/// A hermetic, deterministic record/replay [`BridgeProbe`] fixture (R-7): no
/// live network is ever opened by this type. Each [`BridgeId`] gets its own
/// FIFO script of scripted [`ProbeOutcome`]s; probing a bridge whose script
/// is exhausted (or was never scripted) returns an honest
/// [`ProbeOutcome::Unreachable`] fallback — this type structurally cannot be
/// scripted into fabricating a healthy result once its script runs out.
#[derive(Debug, Default)]
pub struct RecordedProbe {
    scripts: BTreeMap<BridgeId, VecDeque<ProbeOutcome>>,
}

impl RecordedProbe {
    /// Builds an empty recorded-probe fixture (no bridge has a script yet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: sets `bridge`'s script to `outcomes`, replacing any prior
    /// script for that bridge, replayed in the order given.
    #[must_use]
    pub fn with_script(mut self, bridge: BridgeId, outcomes: Vec<ProbeOutcome>) -> Self {
        self.scripts.insert(bridge, outcomes.into_iter().collect());
        self
    }

    /// Appends one more scripted outcome to the back of `bridge`'s script.
    pub fn push_outcome(&mut self, bridge: BridgeId, outcome: ProbeOutcome) {
        self.scripts.entry(bridge).or_default().push_back(outcome);
    }

    /// Returns how many scripted outcomes remain for `bridge` (`0` if it was
    /// never scripted or its script is exhausted).
    #[must_use]
    pub fn remaining(&self, bridge: BridgeId) -> usize {
        self.scripts.get(&bridge).map_or(0, VecDeque::len)
    }
}

impl BridgeProbe for RecordedProbe {
    fn probe(&mut self, bridge: BridgeId, _url: &BridgeUrl) -> ProbeOutcome {
        match self.scripts.get_mut(&bridge).and_then(VecDeque::pop_front) {
            Some(outcome) => outcome,
            None => ProbeOutcome::Unreachable {
                reason: "recorded-probe fixture exhausted (honest-degraded default, never fabricated green)"
                    .to_string(),
            },
        }
    }
}

/// A bridge's derived health, folding its last probe outcome with its
/// breaker's current trust state (honesty law: never `Healthy` unless the
/// last probe succeeded **and** the breaker is fully `Closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    /// No probe has ever been recorded for this client.
    Unknown,
    /// The last probe succeeded and the breaker is fully `Closed`.
    Healthy,
    /// Everything else: the last probe failed, or the breaker is `Open`/
    /// `HalfOpen` regardless of the last probe's own outcome.
    Degraded,
}

impl HealthState {
    /// Returns this health state's canonical wire string, matching
    /// `crate::blackboard::schema::ServiceHealthRow::state`'s documented
    /// values (`"healthy"`, `"degraded"`, `"unknown"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
        }
    }
}

impl std::fmt::Display for HealthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed client for one of the eight federated bridges
/// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4 table): a
/// parse-validated [`BridgeUrl`], a [`BreakerState`] FSM, and the last probe
/// outcome observed, together deriving an honest [`HealthState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeClient {
    bridge: BridgeId,
    url: BridgeUrl,
    breaker: BreakerState,
    last_outcome: Option<ProbeOutcome>,
    last_latency_ms: Option<u64>,
    last_receipt_id: Option<String>,
}

impl BridgeClient {
    /// Builds a client for `bridge`, validating `raw_url` through
    /// [`BridgeUrl::parse`] **at construction time** — the ORAC BUG-033 trap
    /// (a raw `host:port` string) is rejected here, never deferred to the
    /// first probe call. The breaker starts `Closed` and no probe has been
    /// recorded yet (`HealthState::Unknown`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeUrlError`] if `raw_url` fails [`BridgeUrl::parse`].
    pub fn new(bridge: BridgeId, raw_url: &str) -> Result<Self, BridgeUrlError> {
        let url = BridgeUrl::parse(raw_url)?;
        Ok(Self {
            bridge,
            url,
            breaker: BreakerState::closed(),
            last_outcome: None,
            last_latency_ms: None,
            last_receipt_id: None,
        })
    }

    /// Builds a client for `bridge` using its documented default
    /// `http://localhost:{port}` URL
    /// ([`BridgeId::default_port`]) — still routed through
    /// [`BridgeUrl::parse`], never a bypassed literal.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeUrlError`] only if the constructed default URL itself
    /// somehow failed to parse (not expected to occur for any
    /// [`BridgeId`] default, but never bypassed with an infallible
    /// shortcut).
    pub fn default_for(bridge: BridgeId) -> Result<Self, BridgeUrlError> {
        Self::new(bridge, &format!("http://localhost:{}", bridge.default_port()))
    }

    /// Returns the bridge this client speaks to.
    #[must_use]
    pub fn bridge(&self) -> BridgeId {
        self.bridge
    }

    /// Returns this client's parse-validated base URL.
    #[must_use]
    pub fn url(&self) -> &BridgeUrl {
        &self.url
    }

    /// Returns this client's current breaker FSM state.
    #[must_use]
    pub fn breaker(&self) -> BreakerState {
        self.breaker
    }

    /// Returns the last probe's latency, if any probe has ever succeeded.
    #[must_use]
    pub fn last_latency_ms(&self) -> Option<u64> {
        self.last_latency_ms
    }

    /// Returns the last receipt id minted for this bridge's probe, if any.
    #[must_use]
    pub fn last_receipt_id(&self) -> Option<&str> {
        self.last_receipt_id.as_deref()
    }

    /// Records `receipt_id` as the last receipt minted for this bridge.
    pub fn set_last_receipt_id(&mut self, receipt_id: impl Into<String>) {
        self.last_receipt_id = Some(receipt_id.into());
    }

    /// Derives this client's current [`HealthState`] from its last recorded
    /// outcome and its breaker's current state (honesty law: see the module
    /// docs).
    #[must_use]
    pub fn health_state(&self) -> HealthState {
        match &self.last_outcome {
            None => HealthState::Unknown,
            Some(ProbeOutcome::Healthy { .. }) => {
                if self.breaker.is_closed() {
                    HealthState::Healthy
                } else {
                    HealthState::Degraded
                }
            }
            Some(ProbeOutcome::Unreachable { .. }) => HealthState::Degraded,
        }
    }

    /// Records `outcome`, driving the breaker through
    /// [`BreakerState::on_success`]/[`BreakerState::on_failure`] and
    /// updating the last-known latency on success, then returns the
    /// resulting [`HealthState`].
    pub fn record_outcome(&mut self, outcome: ProbeOutcome) -> HealthState {
        self.breaker = match &outcome {
            ProbeOutcome::Healthy { latency_ms } => {
                self.last_latency_ms = Some(*latency_ms);
                self.breaker.on_success()
            }
            ProbeOutcome::Unreachable { .. } => self.breaker.on_failure(),
        };
        self.last_outcome = Some(outcome);
        self.health_state()
    }

    /// Probes this client's bridge through `prober` (a live prober or a
    /// hermetic [`RecordedProbe`] fixture) and records the outcome, exactly
    /// as [`Self::record_outcome`] would.
    pub fn probe_with(&mut self, prober: &mut dyn BridgeProbe) -> HealthState {
        let outcome = prober.probe(self.bridge, &self.url);
        self.record_outcome(outcome)
    }

    /// Advances an `Open` breaker's cool-down clock by `delta` (a no-op for
    /// `Closed`/`HalfOpen` — see [`BreakerState::tick`]).
    pub fn tick(&mut self, delta: Duration) {
        self.breaker = self.breaker.tick(delta);
    }

    /// Projects this client's current state into a
    /// [`ServiceHealthRow`] — the "runtime schema" persistence shape T4.1's
    /// blackboard stores.
    #[must_use]
    pub fn to_service_health_row(&self) -> ServiceHealthRow {
        ServiceHealthRow {
            bridge_id: self.bridge.as_str().to_string(),
            state: self.health_state().as_str().to_string(),
            latency_ms: self.last_latency_ms,
            breaker_state: self.breaker.as_str().to_string(),
            last_receipt_id: self.last_receipt_id.clone(),
        }
    }

    /// Projects this client's current state into a [`ServiceHealthRow`] and
    /// upserts it into `store` (composing
    /// [`crate::blackboard::BlackboardStore::upsert_service_health`], never
    /// re-implementing the table) — the "`ServiceHealthRow` persistence
    /// wiring" this client owns. Returns the row that was persisted.
    pub fn persist(&self, store: &BlackboardStore) -> ServiceHealthRow {
        let row = self.to_service_health_row();
        store.upsert_service_health(row.clone());
        row
    }
}

/// Builds one [`BridgeClient`] per [`BridgeId::ALL`], each using its
/// documented default `http://localhost:{port}` URL.
///
/// # Errors
///
/// Returns [`BridgeUrlError`] if any default URL failed to parse (never
/// expected in practice — every default is a well-formed
/// `http://localhost:{port}` string).
pub fn all_default_clients() -> Result<Vec<BridgeClient>, BridgeUrlError> {
    BridgeId::ALL.into_iter().map(BridgeClient::default_for).collect()
}

/// A minimal, dependency-free HTTP/1.1 GET prober over `std::net::TcpStream`
/// — the live lane's [`BridgeProbe`] implementation. No external HTTP client
/// crate: this mirrors `ll-daemon`'s own `probes.rs` precedent in spirit
/// (small dependency-free HTTP/1.1 GET), independently written here because
/// `ll-comms -> ll-daemon` would close a cycle (D2) — this crate cannot
/// depend on that module.
///
/// This type's socket-opening [`BridgeProbe::probe`] method is exercised by
/// **no test** in this crate (the hermetic-lane law: R-7 recorded fixtures
/// only); its pure sub-helpers ([`parse_host_port`]/[`parse_status_line`])
/// are unit-tested directly without ever opening a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpGetProbe {
    connect_timeout: Duration,
    read_timeout: Duration,
}

impl HttpGetProbe {
    /// Builds a prober with the given connect/read timeouts.
    #[must_use]
    pub fn new(connect_timeout: Duration, read_timeout: Duration) -> Self {
        Self {
            connect_timeout,
            read_timeout,
        }
    }

    /// Returns this prober's connect timeout.
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns this prober's read timeout.
    #[must_use]
    pub fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
}

impl Default for HttpGetProbe {
    fn default() -> Self {
        Self::new(Duration::from_secs(2), Duration::from_secs(3))
    }
}

impl BridgeProbe for HttpGetProbe {
    fn probe(&mut self, bridge: BridgeId, url: &BridgeUrl) -> ProbeOutcome {
        let started = Instant::now();
        let result = parse_host_port(url.as_str())
            .and_then(|(host, port)| probe_over_tcp(&host, port, bridge.health_path(), self.connect_timeout, self.read_timeout));
        match result {
            Ok(status) if (200..300).contains(&status) => ProbeOutcome::Healthy {
                latency_ms: elapsed_ms(started),
            },
            Ok(status) => ProbeOutcome::Unreachable {
                reason: format!("bridge '{bridge}' returned non-2xx status {status}"),
            },
            Err(reason) => ProbeOutcome::Unreachable { reason },
        }
    }
}

/// Splits `raw` into its scheme and post-scheme remainder, mirroring
/// [`BridgeUrl::parse`]'s own scheme recognition (`http://`/`https://` only).
fn split_scheme(raw: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = raw.strip_prefix("https://") {
        Some(("https", rest))
    } else {
        raw.strip_prefix("http://").map(|rest| ("http", rest))
    }
}

/// Parses a validated [`BridgeUrl`]'s text into `(host, port)`, defaulting
/// the port to the scheme's well-known default (`80`/`443`) when absent, and
/// ignoring any trailing path suffix — pure, no I/O, fully unit-tested
/// without opening a socket.
fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let (scheme, rest) = split_scheme(raw).ok_or_else(|| format!("bridge url '{raw}' is missing an http/https scheme"))?;
    if scheme == "https" {
        return Err("https bridge probing is unavailable without a TLS transport; refusing plaintext downgrade".to_string());
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(format!("bridge url '{raw}' has an empty authority"));
    }
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| format!("bridge url '{raw}' has an unterminated IPv6 host"))?;
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| format!("bridge url '{raw}' has an invalid authority"))?
                .parse::<u16>()
                .map_err(|_| format!("bridge url '{raw}' has an invalid port"))?
        };
        if host.is_empty() || port == 0 {
            return Err(format!("bridge url '{raw}' has an empty host or zero port"));
        }
        return Ok((host.to_string(), port));
    }
    match authority.split_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() {
                return Err(format!("bridge url '{raw}' has an empty host"));
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("bridge url '{raw}' has an invalid port '{port_str}'"))?;
            if port == 0 {
                return Err(format!("bridge url '{raw}' has a zero port"));
            }
            Ok((host.to_string(), port))
        }
        None => Ok((authority.to_string(), default_port)),
    }
}

/// Parses an HTTP/1.1 status line (`"HTTP/1.1 200 OK"`) into its numeric
/// status code — pure, no I/O, fully unit-tested without opening a socket.
fn parse_status_line(line: &str) -> Result<u16, String> {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    let http_version = parts.next().ok_or_else(|| "empty HTTP status line".to_string())?;
    if !matches!(http_version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(format!("status line '{trimmed}' is missing an HTTP version"));
    }
    let code = parts.next().ok_or_else(|| format!("status line '{trimmed}' is missing a status code"))?;
    let status = code
        .parse::<u16>()
        .map_err(|_| format!("status line '{trimmed}' has a non-numeric status code '{code}'"))?;
    if !(100..=599).contains(&status) {
        return Err(format!("status line '{trimmed}' has an out-of-range status code '{status}'"));
    }
    Ok(status)
}

/// Performs the actual dependency-free HTTP/1.1 GET over `std::net`. Every
/// fallible step surfaces its error as a `String` reason — no swallowed
/// `Result`, no `unwrap`/`expect`. Never exercised by this crate's own test
/// suite (hermetic-lane law: no live network in tests); the live lane is a
/// later daemon-side wiring concern.
fn probe_over_tcp(host: &str, port: u16, path: &str, connect_timeout: Duration, read_timeout: Duration) -> Result<u16, String> {
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("resolving '{host}:{port}' failed: {err}"))?;
    let addr = addrs.next().ok_or_else(|| format!("host '{host}' resolved to no addresses"))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, connect_timeout).map_err(|err| format!("connecting to '{host}:{port}' failed: {err}"))?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|err| format!("setting read timeout failed: {err}"))?;
    stream
        .set_write_timeout(Some(connect_timeout))
        .map_err(|err| format!("setting write timeout failed: {err}"))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: ll-comms-bridge-probe/1\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("writing probe request failed: {err}"))?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let bytes_read = reader
        .by_ref()
        .take(1025)
        .read_line(&mut status_line)
        .map_err(|err| format!("reading probe response failed: {err}"))?;
    if bytes_read > 1024 || !status_line.ends_with('\n') {
        return Err("bridge HTTP status line exceeded 1024 bytes or was unterminated".to_string());
    }
    parse_status_line(&status_line)
}

/// Converts an [`Instant::elapsed`] duration into whole milliseconds,
/// saturating at [`u64::MAX`] rather than panicking on an implausibly large
/// duration (no `unwrap`/`expect`).
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        all_default_clients, elapsed_ms, parse_host_port, parse_status_line, split_scheme, BridgeClient, HealthState,
        HttpGetProbe, ProbeOutcome, RecordedProbe,
    };
    use crate::blackboard::BlackboardStore;
    use crate::bridges::registry::BridgeId;

    // ---- ProbeOutcome ---------------------------------------------------------

    #[test]
    fn is_healthy_true_only_for_healthy_variant() {
        assert!(ProbeOutcome::Healthy { latency_ms: 5 }.is_healthy());
        assert!(!ProbeOutcome::Unreachable { reason: "x".to_string() }.is_healthy());
    }

    #[test]
    fn is_unreachable_true_only_for_unreachable_variant() {
        assert!(ProbeOutcome::Unreachable { reason: "x".to_string() }.is_unreachable());
        assert!(!ProbeOutcome::Healthy { latency_ms: 5 }.is_unreachable());
    }

    #[test]
    fn probe_outcome_is_cloneable_and_structurally_comparable() {
        let a = ProbeOutcome::Healthy { latency_ms: 12 };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn probe_outcome_debug_is_non_empty() {
        let outcome = ProbeOutcome::Unreachable { reason: "boom".to_string() };
        assert!(!format!("{outcome:?}").is_empty());
    }

    // ---- HealthState ------------------------------------------------------------

    #[test]
    fn health_state_as_str_matches_the_three_canonical_strings() {
        assert_eq!(HealthState::Unknown.as_str(), "unknown");
        assert_eq!(HealthState::Healthy.as_str(), "healthy");
        assert_eq!(HealthState::Degraded.as_str(), "degraded");
    }

    #[test]
    fn health_state_display_matches_as_str() {
        assert_eq!(HealthState::Degraded.to_string(), "degraded");
    }

    #[test]
    fn health_state_is_copy_and_eq() {
        let a = HealthState::Healthy;
        let b = a;
        assert_eq!(a, b);
    }

    // ---- BridgeClient construction ------------------------------------------------

    #[test]
    fn new_rejects_a_raw_host_port_string_at_construction_never_at_call_time() {
        // The exact ORAC BUG-033 shape: construction must fail immediately.
        let err = BridgeClient::new(BridgeId::Orac, "localhost:8133").expect_err("must fail");
        assert!(err.to_string().contains("scheme"));
    }

    #[test]
    fn new_accepts_a_valid_http_url() {
        let client = BridgeClient::new(BridgeId::Wfe2, "http://localhost:8143").expect("valid url");
        assert_eq!(client.bridge(), BridgeId::Wfe2);
        assert_eq!(client.url().as_str(), "http://localhost:8143");
    }

    #[test]
    fn default_for_builds_a_valid_localhost_url_for_every_bridge() {
        for bridge in BridgeId::ALL {
            let client = BridgeClient::default_for(bridge).expect("default url must parse");
            assert!(client.url().as_str().starts_with("http://localhost:"));
        }
    }

    #[test]
    fn all_default_clients_returns_exactly_eight_clients() {
        let clients = all_default_clients().expect("all defaults parse");
        assert_eq!(clients.len(), 8);
    }

    #[test]
    fn all_default_clients_cover_every_distinct_bridge() {
        let clients = all_default_clients().expect("all defaults parse");
        let mut bridges: Vec<BridgeId> = clients.iter().map(BridgeClient::bridge).collect();
        bridges.sort();
        bridges.dedup();
        assert_eq!(bridges.len(), 8);
    }

    #[test]
    fn new_construction_never_probes_the_network() {
        // Constructing a client for an address nothing listens on must
        // still succeed immediately (construction only parses the URL; it
        // never opens a socket).
        let client = BridgeClient::new(BridgeId::Lcm, "http://localhost:1").expect("parse succeeds regardless of reachability");
        assert_eq!(client.health_state(), HealthState::Unknown);
    }

    #[test]
    fn fresh_client_starts_closed_and_unknown() {
        let client = BridgeClient::default_for(BridgeId::Me).expect("valid");
        assert!(client.breaker().is_closed());
        assert_eq!(client.health_state(), HealthState::Unknown);
        assert_eq!(client.last_latency_ms(), None);
        assert_eq!(client.last_receipt_id(), None);
    }

    // ---- record_outcome / health_state ---------------------------------------------

    #[test]
    fn a_single_success_yields_healthy_and_keeps_the_breaker_closed() {
        let mut client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
        let state = client.record_outcome(ProbeOutcome::Healthy { latency_ms: 7 });
        assert_eq!(state, HealthState::Healthy);
        assert!(client.breaker().is_closed());
        assert_eq!(client.last_latency_ms(), Some(7));
    }

    #[test]
    fn a_single_failure_yields_degraded_even_while_the_breaker_stays_closed() {
        let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
        let state = client.record_outcome(ProbeOutcome::Unreachable { reason: "timeout".to_string() });
        assert_eq!(state, HealthState::Degraded, "a failed probe is never healthy, even below the trip threshold");
        assert!(client.breaker().is_closed());
    }

    #[test]
    fn five_consecutive_failures_trip_the_breaker_open_and_state_stays_degraded() {
        let mut client = BridgeClient::default_for(BridgeId::Synthex).expect("valid");
        let mut last_state = HealthState::Unknown;
        for _ in 0..5 {
            last_state = client.record_outcome(ProbeOutcome::Unreachable { reason: "refused".to_string() });
        }
        assert!(client.breaker().is_open(), "dead service must trip the breaker open");
        assert_eq!(last_state, HealthState::Degraded, "an open breaker's service must render degraded, never green");
    }

    #[test]
    fn a_success_recorded_against_an_open_breaker_is_tolerated_and_still_degraded() {
        let mut client = BridgeClient::default_for(BridgeId::Tierwright).expect("valid");
        for _ in 0..5 {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "refused".to_string() });
        }
        assert!(client.breaker().is_open());
        let state = client.record_outcome(ProbeOutcome::Healthy { latency_ms: 3 });
        assert!(client.breaker().is_open(), "on_success against Open is tolerated, not honored");
        assert_eq!(state, HealthState::Degraded, "must never fabricate healthy while the breaker is open");
    }

    #[test]
    fn full_cycle_through_bridge_client_ends_healthy() {
        let mut client = BridgeClient::default_for(BridgeId::Wfe).expect("valid");
        for _ in 0..5 {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
        }
        assert!(client.breaker().is_open());
        client.tick(Duration::from_secs(10));
        assert!(client.breaker().is_half_open());
        let mut state = HealthState::Unknown;
        for _ in 0..3 {
            state = client.record_outcome(ProbeOutcome::Healthy { latency_ms: 4 });
        }
        assert!(client.breaker().is_closed());
        assert_eq!(state, HealthState::Healthy);
    }

    #[test]
    fn latency_is_retained_across_a_subsequent_failure() {
        let mut client = BridgeClient::default_for(BridgeId::Wfe2).expect("valid");
        client.record_outcome(ProbeOutcome::Healthy { latency_ms: 42 });
        client.record_outcome(ProbeOutcome::Unreachable { reason: "blip".to_string() });
        assert_eq!(client.last_latency_ms(), Some(42), "the last known good latency must not be erased by a failure");
    }

    #[test]
    fn tick_before_cooldown_stays_open() {
        let mut client = BridgeClient::default_for(BridgeId::Lcm).expect("valid");
        for _ in 0..5 {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
        }
        client.tick(Duration::from_secs(1));
        assert!(client.breaker().is_open());
    }

    #[test]
    fn tick_on_a_closed_breaker_is_a_no_op() {
        let mut client = BridgeClient::default_for(BridgeId::Me).expect("valid");
        client.record_outcome(ProbeOutcome::Healthy { latency_ms: 1 });
        client.tick(Duration::from_secs(999));
        assert!(client.breaker().is_closed());
    }

    // ---- to_service_health_row / persist -------------------------------------------

    #[test]
    fn to_service_health_row_projects_the_bridge_id_string() {
        let client = BridgeClient::default_for(BridgeId::Tierwright).expect("valid");
        let row = client.to_service_health_row();
        assert_eq!(row.bridge_id, "tierwright");
    }

    #[test]
    fn to_service_health_row_state_is_unknown_before_any_probe() {
        let client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
        assert_eq!(client.to_service_health_row().state, "unknown");
    }

    #[test]
    fn to_service_health_row_state_is_never_healthy_when_the_breaker_is_open() {
        let mut client = BridgeClient::default_for(BridgeId::Synthex).expect("valid");
        for _ in 0..5 {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
        }
        let row = client.to_service_health_row();
        assert_eq!(row.state, "degraded");
        assert_eq!(row.breaker_state, "open");
    }

    #[test]
    fn to_service_health_row_projects_last_receipt_id() {
        let mut client = BridgeClient::default_for(BridgeId::Wfe).expect("valid");
        client.set_last_receipt_id("receipt-9");
        assert_eq!(client.to_service_health_row().last_receipt_id, Some("receipt-9".to_string()));
    }

    #[test]
    fn set_last_receipt_id_is_readable_back() {
        let mut client = BridgeClient::default_for(BridgeId::Wfe2).expect("valid");
        client.set_last_receipt_id("r-1".to_string());
        assert_eq!(client.last_receipt_id(), Some("r-1"));
    }

    #[test]
    fn persist_upserts_the_projected_row_into_the_blackboard_store() {
        let store = BlackboardStore::new();
        let mut client = BridgeClient::default_for(BridgeId::Me).expect("valid");
        client.record_outcome(ProbeOutcome::Healthy { latency_ms: 8 });
        let persisted = client.persist(&store);
        assert_eq!(store.get_service_health("me"), Some(persisted));
    }

    #[test]
    fn persist_overwrites_the_prior_row_for_the_same_bridge() {
        let store = BlackboardStore::new();
        let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
        client.record_outcome(ProbeOutcome::Healthy { latency_ms: 1 });
        client.persist(&store);
        for _ in 0..5 {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
        }
        client.persist(&store);
        assert_eq!(store.service_health_count(), 1, "the same bridge id must upsert, not duplicate");
        assert_eq!(store.get_service_health("pv2").map(|row| row.state), Some("degraded".to_string()));
    }

    // ---- RecordedProbe fixture ------------------------------------------------------

    #[test]
    fn a_fresh_recorded_probe_has_no_remaining_scripted_outcomes() {
        let probe = RecordedProbe::new();
        assert_eq!(probe.remaining(BridgeId::Orac), 0);
    }

    #[test]
    fn default_trait_builds_an_empty_recorded_probe_too() {
        let probe = RecordedProbe::default();
        assert_eq!(probe.remaining(BridgeId::Me), 0);
    }

    #[test]
    fn with_script_replays_outcomes_in_scripted_order() {
        let mut probe = RecordedProbe::new().with_script(
            BridgeId::Orac,
            vec![
                ProbeOutcome::Healthy { latency_ms: 1 },
                ProbeOutcome::Unreachable { reason: "second".to_string() },
            ],
        );
        let mut client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
        assert_eq!(client.probe_with(&mut probe), HealthState::Healthy);
        assert_eq!(client.probe_with(&mut probe), HealthState::Degraded);
    }

    #[test]
    fn an_exhausted_script_falls_back_to_an_honest_unreachable_never_a_fabricated_healthy() {
        let mut probe = RecordedProbe::new().with_script(BridgeId::Wfe, vec![ProbeOutcome::Healthy { latency_ms: 1 }]);
        let mut client = BridgeClient::default_for(BridgeId::Wfe).expect("valid");
        assert_eq!(client.probe_with(&mut probe), HealthState::Healthy);
        // Second probe: script is exhausted -- must be honest-degraded.
        assert_eq!(client.probe_with(&mut probe), HealthState::Degraded);
    }

    #[test]
    fn push_outcome_appends_to_an_existing_script() {
        let mut probe = RecordedProbe::new();
        probe.push_outcome(BridgeId::Lcm, ProbeOutcome::Healthy { latency_ms: 2 });
        probe.push_outcome(BridgeId::Lcm, ProbeOutcome::Healthy { latency_ms: 3 });
        assert_eq!(probe.remaining(BridgeId::Lcm), 2);
    }

    #[test]
    fn remaining_is_zero_for_a_bridge_that_was_never_scripted() {
        let probe = RecordedProbe::new().with_script(BridgeId::Orac, vec![ProbeOutcome::Healthy { latency_ms: 1 }]);
        assert_eq!(probe.remaining(BridgeId::Me), 0);
    }

    #[test]
    fn probing_one_bridge_never_consumes_another_bridges_script() {
        let mut probe = RecordedProbe::new()
            .with_script(BridgeId::Orac, vec![ProbeOutcome::Healthy { latency_ms: 1 }])
            .with_script(BridgeId::Me, vec![ProbeOutcome::Healthy { latency_ms: 2 }]);
        let mut orac = BridgeClient::default_for(BridgeId::Orac).expect("valid");
        orac.probe_with(&mut probe);
        assert_eq!(probe.remaining(BridgeId::Me), 1, "probing orac must not touch me's script");
    }

    // ---- pure http helpers: parse_host_port ------------------------------------------

    #[test]
    fn parse_host_port_extracts_an_explicit_port() {
        assert_eq!(parse_host_port("http://localhost:8133").expect("ok"), ("localhost".to_string(), 8133));
    }

    #[test]
    fn parse_host_port_defaults_to_eighty_for_http_without_a_port() {
        assert_eq!(parse_host_port("http://localhost").expect("ok"), ("localhost".to_string(), 80));
    }

    #[test]
    fn parse_host_port_refuses_https_without_a_tls_transport() {
        assert!(parse_host_port("https://localhost").is_err());
    }

    #[test]
    fn parse_host_port_ignores_a_trailing_path() {
        assert_eq!(
            parse_host_port("http://localhost:8180/api/health").expect("ok"),
            ("localhost".to_string(), 8180)
        );
    }

    #[test]
    fn parse_host_port_rejects_a_missing_scheme() {
        assert!(parse_host_port("localhost:8133").is_err());
    }

    #[test]
    fn parse_host_port_rejects_an_empty_host_with_only_a_port() {
        assert!(parse_host_port("http://:8133").is_err());
    }

    #[test]
    fn parse_host_port_rejects_a_non_numeric_port() {
        assert!(parse_host_port("http://localhost:notaport").is_err());
    }

    #[test]
    fn parse_host_port_accepts_bracketed_ipv6_loopback_and_rejects_zero_port() {
        assert_eq!(
            parse_host_port("http://[::1]:8133/health").expect("valid"),
            ("::1".to_string(), 8133)
        );
        assert!(parse_host_port("http://localhost:0").is_err());
        assert!(parse_host_port("http://[::1]:0").is_err());
    }

    #[test]
    fn split_scheme_recognizes_both_http_and_https() {
        assert_eq!(split_scheme("http://x"), Some(("http", "x")));
        assert_eq!(split_scheme("https://x"), Some(("https", "x")));
        assert_eq!(split_scheme("ftp://x"), None);
    }

    // ---- pure http helpers: parse_status_line ----------------------------------------

    #[test]
    fn parse_status_line_extracts_200() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n").expect("ok"), 200);
    }

    #[test]
    fn parse_status_line_extracts_404() {
        assert_eq!(parse_status_line("HTTP/1.1 404 Not Found\r\n").expect("ok"), 404);
    }

    #[test]
    fn parse_status_line_rejects_an_empty_line() {
        assert!(parse_status_line("").is_err());
    }

    #[test]
    fn parse_status_line_rejects_a_missing_http_version() {
        assert!(parse_status_line("200 OK\r\n").is_err());
    }

    #[test]
    fn parse_status_line_rejects_a_missing_status_code() {
        assert!(parse_status_line("HTTP/1.1\r\n").is_err());
    }

    #[test]
    fn parse_status_line_rejects_a_non_numeric_status_code() {
        assert!(parse_status_line("HTTP/1.1 OK OK\r\n").is_err());
    }

    #[test]
    fn parse_status_line_rejects_wrong_versions_and_out_of_range_codes() {
        for line in ["HTTP/2 200 OK", "HTTP/1.1 99 Nope", "HTTP/1.1 600 Nope"] {
            assert!(parse_status_line(line).is_err(), "{line:?} must be refused");
        }
    }

    #[test]
    fn parse_status_line_trims_surrounding_whitespace() {
        assert_eq!(parse_status_line("   HTTP/1.1 204 No Content   \r\n").expect("ok"), 204);
    }

    // ---- HttpGetProbe config surface (no sockets opened) -----------------------------

    #[test]
    fn http_get_probe_default_has_sane_positive_timeouts() {
        let probe = HttpGetProbe::default();
        assert!(probe.connect_timeout() > Duration::ZERO);
        assert!(probe.read_timeout() > Duration::ZERO);
    }

    #[test]
    fn http_get_probe_new_stores_the_given_timeouts() {
        let probe = HttpGetProbe::new(Duration::from_millis(50), Duration::from_millis(75));
        assert_eq!(probe.connect_timeout(), Duration::from_millis(50));
        assert_eq!(probe.read_timeout(), Duration::from_millis(75));
    }

    #[test]
    fn http_get_probe_is_copy_and_debug() {
        let probe = HttpGetProbe::default();
        let copy = probe;
        assert_eq!(probe, copy);
        assert!(!format!("{probe:?}").is_empty());
    }

    // ---- elapsed_ms -----------------------------------------------------------------

    #[test]
    fn elapsed_ms_is_non_negative_and_small_for_an_immediate_call() {
        let started = std::time::Instant::now();
        let elapsed = elapsed_ms(started);
        assert!(elapsed < 1000, "an immediate call must not report a huge elapsed time: {elapsed}");
    }
}
