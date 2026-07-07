//! `BridgeId` — the eight federated bridges (`specs/COMMS_COORDINATION.md`
//! §5), frozen as a shared type (D4) so Hermes Glass (`ll-glass`, T4.4b) and
//! [`crate::receipt_coverage`] (T4.6, which mirrors bridge health into
//! expected-receipt reasoning) can name a bridge without depending on
//! T4.3's typed bridge clients.
//!
//! Federation law (D-7, LLH never rewrites the services it federates with):
//! this enum only names the eight bridges and their well-known defaults; it
//! carries no client/probe logic (that is [`super::probe`], T4.3's write
//! lease).

/// The eight federated bridges LLH speaks to (`specs/COMMS_COORDINATION.md`
/// §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BridgeId {
    /// ORAC Sidecar — hook forwarding, field/thermal reads, RALPH telemetry
    /// (read).
    Orac,
    /// Pane-Vortex V2 — sphere/Kuramoto field reads; pane-vortex
    /// registration.
    Pv2,
    /// SYNTHEX v2 — thermal/ingest signals.
    Synthex,
    /// Workflow Engine v1 — workflow rows.
    Wfe,
    /// Workflow Engine v2 — stage events, `/runs` (receipt federation).
    Wfe2,
    /// LCM — convergence loops for iterative lattice campaigns.
    Lcm,
    /// TIERWRIGHT — model routing counsel (P8 seed).
    Tierwright,
    /// Maintenance Engine — maintenance/health.
    Me,
}

impl BridgeId {
    /// All eight bridges, in the spec's declared order.
    pub const ALL: [Self; 8] = [
        Self::Orac,
        Self::Pv2,
        Self::Synthex,
        Self::Wfe,
        Self::Wfe2,
        Self::Lcm,
        Self::Tierwright,
        Self::Me,
    ];

    /// Returns the bridge's canonical lowercase identifier, matching
    /// `crate::blackboard::schema::ServiceHealthRow::bridge_id`'s expected
    /// value for this bridge.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Orac => "orac",
            Self::Pv2 => "pv2",
            Self::Synthex => "synthex",
            Self::Wfe => "wfe",
            Self::Wfe2 => "wfe2",
            Self::Lcm => "lcm",
            Self::Tierwright => "tierwright",
            Self::Me => "me",
        }
    }

    /// Returns the bridge's well-known habitat port
    /// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4 table). This is a
    /// documented default, not a validated config value — T4.3's own
    /// `probe.rs` pairs it with [`super::url::BridgeUrl::parse`] rather
    /// than trusting a bare `host:port` (the ORAC BUG-033 trap this
    /// crate's `url` module designs out).
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Orac => 8133,
            Self::Pv2 => 8132,
            Self::Synthex => 8092,
            Self::Wfe => 8142,
            Self::Wfe2 => 8143,
            Self::Lcm => 8200,
            Self::Tierwright => 8201,
            Self::Me => 8180,
        }
    }

    /// Returns the bridge's health-check path. Every bridge defaults to
    /// `"/health"` except the Maintenance Engine, which is path-map aware
    /// (`/api/health` — the cc-health lesson, mechanical: probing a bare
    /// `:8180/health` renders a live service falsely DOWN).
    #[must_use]
    pub fn health_path(self) -> &'static str {
        match self {
            Self::Me => "/api/health",
            Self::Orac | Self::Pv2 | Self::Synthex | Self::Wfe | Self::Wfe2 | Self::Lcm | Self::Tierwright => {
                "/health"
            }
        }
    }
}

impl std::fmt::Display for BridgeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::BridgeId;

    #[test]
    fn all_contains_exactly_eight_bridges() {
        assert_eq!(BridgeId::ALL.len(), 8);
    }

    #[test]
    fn all_bridge_ids_are_pairwise_distinct() {
        let mut names: Vec<&str> = BridgeId::ALL.iter().map(|b| b.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 8);
    }

    #[test]
    fn as_str_matches_the_documented_lowercase_ids() {
        assert_eq!(BridgeId::Orac.as_str(), "orac");
        assert_eq!(BridgeId::Pv2.as_str(), "pv2");
        assert_eq!(BridgeId::Synthex.as_str(), "synthex");
        assert_eq!(BridgeId::Wfe.as_str(), "wfe");
        assert_eq!(BridgeId::Wfe2.as_str(), "wfe2");
        assert_eq!(BridgeId::Lcm.as_str(), "lcm");
        assert_eq!(BridgeId::Tierwright.as_str(), "tierwright");
        assert_eq!(BridgeId::Me.as_str(), "me");
    }

    #[test]
    fn default_ports_match_the_ultraplate_services_table() {
        assert_eq!(BridgeId::Orac.default_port(), 8133);
        assert_eq!(BridgeId::Pv2.default_port(), 8132);
        assert_eq!(BridgeId::Synthex.default_port(), 8092);
        assert_eq!(BridgeId::Wfe.default_port(), 8142);
        assert_eq!(BridgeId::Wfe2.default_port(), 8143);
        assert_eq!(BridgeId::Lcm.default_port(), 8200);
        assert_eq!(BridgeId::Tierwright.default_port(), 8201);
        assert_eq!(BridgeId::Me.default_port(), 8180);
    }

    #[test]
    fn all_default_ports_are_pairwise_distinct() {
        let mut ports: Vec<u16> = BridgeId::ALL.iter().map(|b| b.default_port()).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), 8);
    }

    #[test]
    fn only_maintenance_engine_uses_the_api_health_path() {
        for bridge in BridgeId::ALL {
            let expected = if bridge == BridgeId::Me { "/api/health" } else { "/health" };
            assert_eq!(bridge.health_path(), expected);
        }
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(BridgeId::Tierwright.to_string(), "tierwright");
    }

    #[test]
    fn bridge_id_is_totally_ordered_by_declaration() {
        let mut shuffled = vec![BridgeId::Me, BridgeId::Orac, BridgeId::Lcm];
        shuffled.sort();
        assert_eq!(shuffled, vec![BridgeId::Orac, BridgeId::Lcm, BridgeId::Me]);
    }

    #[test]
    fn bridge_id_is_hashable_for_set_membership() {
        let mut set = std::collections::HashSet::new();
        set.insert(BridgeId::Orac);
        set.insert(BridgeId::Orac);
        set.insert(BridgeId::Pv2);
        assert_eq!(set.len(), 2);
    }
}
