//! `Rung` — the fleet delivery ladder's four rungs, in daemon-owned descent
//! order (`specs/COMMS_COORDINATION.md` §4: "Zellij pipe (µs–ms) → atuin KV
//! (durable, survives total service death) → PV2 UDS bus (high-rate) →
//! fleet-ctl (~6s fallback). The daemon owns ladder descent; Hermes Glass
//! renders rung health.").
//!
//! # Frozen shared contract (D4)
//!
//! Minted by the P4 A1 architect pass so Hermes Glass (`ll-glass`, T4.4b)
//! can render per-rung health without depending on [`super::descent`]'s
//! (T4.4a's own write lease) actual descent-policy internals.

/// The fleet delivery ladder's four rungs, in descent order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rung {
    /// Rung 1: Zellij pipe (µs–ms) — the fastest, tried first.
    ZellijPipe,
    /// Rung 2: atuin KV (durable — survives total service death,
    /// GATE-LL-4 hermetic criterion #4).
    AtuinKv,
    /// Rung 3: PV2 UDS bus (high-rate).
    Pv2Uds,
    /// Rung 4: fleet-ctl (~6s fallback) — the last resort.
    FleetCtl,
}

impl Rung {
    /// All four rungs, in descent order.
    pub const ALL: [Self; 4] = [Self::ZellijPipe, Self::AtuinKv, Self::Pv2Uds, Self::FleetCtl];

    /// Returns this rung's canonical wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZellijPipe => "zellij_pipe",
            Self::AtuinKv => "atuin_kv",
            Self::Pv2Uds => "pv2_uds",
            Self::FleetCtl => "fleet_ctl",
        }
    }

    /// Returns this rung's 1-based ordinal in the descent order (`1`..`4`).
    #[must_use]
    pub fn ordinal(self) -> u8 {
        match self {
            Self::ZellijPipe => 1,
            Self::AtuinKv => 2,
            Self::Pv2Uds => 3,
            Self::FleetCtl => 4,
        }
    }

    /// Returns the next rung the daemon descends to on this rung's
    /// failure, or `None` if this is already the last rung
    /// ([`Self::FleetCtl`]).
    #[must_use]
    pub fn next(self) -> Option<Self> {
        match self {
            Self::ZellijPipe => Some(Self::AtuinKv),
            Self::AtuinKv => Some(Self::Pv2Uds),
            Self::Pv2Uds => Some(Self::FleetCtl),
            Self::FleetCtl => None,
        }
    }

    /// Returns `true` only for the one rung `specs/COMMS_COORDINATION.md`
    /// §4/§7 and GATE-LL-4 hermetic criterion #4 explicitly assert survives
    /// a total daemon/habitat-service death (atuin KV). This is a
    /// conservative, honest default — [`super::descent`] (T4.4a) may prove
    /// a broader survivability claim for the other rungs via its own live
    /// daemon-kill drill, but this type never fabricates one.
    #[must_use]
    pub fn survives_daemon_kill(self) -> bool {
        matches!(self, Self::AtuinKv)
    }
}

impl std::fmt::Display for Rung {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Rung;

    #[test]
    fn all_contains_exactly_four_rungs() {
        assert_eq!(Rung::ALL.len(), 4);
    }

    #[test]
    fn all_rungs_are_pairwise_distinct() {
        let mut names: Vec<&str> = Rung::ALL.iter().map(|r| r.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 4);
    }

    #[test]
    fn as_str_matches_the_canonical_wire_strings() {
        assert_eq!(Rung::ZellijPipe.as_str(), "zellij_pipe");
        assert_eq!(Rung::AtuinKv.as_str(), "atuin_kv");
        assert_eq!(Rung::Pv2Uds.as_str(), "pv2_uds");
        assert_eq!(Rung::FleetCtl.as_str(), "fleet_ctl");
    }

    #[test]
    fn ordinals_are_one_based_and_ascending_in_descent_order() {
        assert_eq!(Rung::ZellijPipe.ordinal(), 1);
        assert_eq!(Rung::AtuinKv.ordinal(), 2);
        assert_eq!(Rung::Pv2Uds.ordinal(), 3);
        assert_eq!(Rung::FleetCtl.ordinal(), 4);
    }

    #[test]
    fn next_chains_through_the_full_descent_order() {
        assert_eq!(Rung::ZellijPipe.next(), Some(Rung::AtuinKv));
        assert_eq!(Rung::AtuinKv.next(), Some(Rung::Pv2Uds));
        assert_eq!(Rung::Pv2Uds.next(), Some(Rung::FleetCtl));
    }

    #[test]
    fn fleet_ctl_has_no_next_rung() {
        assert_eq!(Rung::FleetCtl.next(), None);
    }

    #[test]
    fn only_atuin_kv_is_asserted_to_survive_a_daemon_kill() {
        for rung in Rung::ALL {
            assert_eq!(rung.survives_daemon_kill(), matches!(rung, Rung::AtuinKv));
        }
    }

    #[test]
    fn rung_is_totally_ordered_by_descent_order() {
        let mut shuffled = vec![Rung::FleetCtl, Rung::ZellijPipe, Rung::Pv2Uds];
        shuffled.sort();
        assert_eq!(shuffled, vec![Rung::ZellijPipe, Rung::Pv2Uds, Rung::FleetCtl]);
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(Rung::Pv2Uds.to_string(), "pv2_uds");
    }

    #[test]
    fn repeated_next_calls_from_the_first_rung_visit_every_rung_exactly_once() {
        let mut visited = vec![Rung::ZellijPipe];
        let mut current = Rung::ZellijPipe;
        while let Some(next) = current.next() {
            visited.push(next);
            current = next;
        }
        assert_eq!(visited, Rung::ALL.to_vec());
    }
}
