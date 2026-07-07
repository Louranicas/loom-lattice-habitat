//! T4.4b acceptance tests: Hermes Glass (`rungs`/`bridges`) + Warden Glass
//! (`consent_audit`), per `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5/§7
//! and the GATE-LL-4 hermetic criterion #4 acceptance triad this fiber's
//! own contract binds: "ladder descent on induced rung failure; KV
//! dispatch survives daemon kill; stale-never-green property" (the
//! daemon-kill drill itself lives in `ll-comms`'s own
//! `ladder::descent::tests` — a pure decision-policy proof, out of this
//! pure-render crate's scope; this file proves the two claims that ARE
//! this crate's own: an induced rung failure renders honestly here, and
//! stale data never renders green across every module this fiber owns).
//!
//! Per-fixture unit tests already live alongside each module's own
//! `fixtures_tests` (`crates/ll-glass/src/modules/{hermes,warden}/*.rs`);
//! this file proves cross-module and at-scale properties instead, matching
//! this crate's own `tests/flood.rs` convention (a dedicated top-level
//! properties file, no `proptest` dependency in this crate — manual
//! sweeps over the crate's own public API only).

use ll_comms::blackboard::schema::ConsentAuditRow;
use ll_comms::bridges::breaker::BreakerState;
use ll_comms::bridges::registry::BridgeId;
use ll_comms::ladder::rung::Rung;
use ll_comms::receipt_coverage::verdict::{CoverageReport, CoverageVerdict};
use ll_core::PermissionClass;

use ll_glass::modules::hermes::bridges::{self as hermes_bridges, BridgeStatus, BridgesState};
use ll_glass::modules::hermes::rungs::{self as hermes_rungs, RungStatus, RungsState};
use ll_glass::modules::warden::consent_audit::{self as warden_consent, ConsentAuditState};
use ll_glass::renderkit::{Color, Staleness};

// ── contract sanity: three distinct topics, three non-empty alarm tables ────

#[test]
fn all_three_module_contracts_load_and_register_distinct_topics() {
    let rungs = hermes_rungs::contract().expect("rungs contract loads");
    let bridges = hermes_bridges::contract().expect("bridges contract loads");
    let consent = warden_consent::contract().expect("consent_audit contract loads");
    let mut sorted: Vec<&str> = vec![rungs.topic(), bridges.topic(), consent.topic()];
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 3, "every module must own a distinct lattice:// topic");
}

#[test]
fn all_three_module_contracts_declare_a_non_empty_alarm_table() {
    for count in [
        hermes_rungs::contract().expect("valid").alarm_count(),
        hermes_bridges::contract().expect("valid").alarm_count(),
        warden_consent::contract().expect("valid").alarm_count(),
    ] {
        assert!(count > 0, "every glass module must declare at least one ISA-18.2 alarm");
    }
}

// ── induced rung failure: a live-narrative scenario at the Glass layer ──────

#[test]
fn an_induced_zellij_pipe_failure_renders_a_dead_row_but_leaves_other_rungs_healthy() {
    // Narrative: rung 1 (Zellij pipe) has just failed enough times that the
    // daemon's ladder marked it unreachable; the other three rungs are
    // untouched by this particular induced failure.
    let contract = hermes_rungs::contract().expect("valid");
    let state = RungsState {
        rungs: vec![
            RungStatus::new(Rung::ZellijPipe, false, 3),
            RungStatus::new(Rung::AtuinKv, true, 0),
            RungStatus::new(Rung::Pv2Uds, true, 0),
            RungStatus::new(Rung::FleetCtl, true, 0),
        ],
        staleness: Staleness::Fresh,
    };
    let frame = hermes_rungs::render(&contract, &state).expect("valid");
    assert_eq!(frame.rows[0].color, Color::Grey, "the induced-failure rung must render degraded");
    assert!(frame.rows[1..].iter().all(|row| row.color == Color::DimWhite), "untouched rungs stay quiet");
    let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["rung_dead"], "an induced non-terminal failure fires exactly one alarm");
}

#[test]
fn an_induced_failure_that_reaches_fleet_ctl_fires_the_critical_last_resort_alarm() {
    // Narrative: the daemon's ladder has descended all the way down and
    // fleet-ctl itself is now unreachable too — the worst honest state this
    // module can render.
    let contract = hermes_rungs::contract().expect("valid");
    let state = RungsState {
        rungs: vec![
            RungStatus::new(Rung::ZellijPipe, false, 1),
            RungStatus::new(Rung::AtuinKv, false, 1),
            RungStatus::new(Rung::Pv2Uds, false, 1),
            RungStatus::new(Rung::FleetCtl, false, 1),
        ],
        staleness: Staleness::Fresh,
    };
    let frame = hermes_rungs::render(&contract, &state).expect("valid");
    assert_eq!(frame.alarms.shown[0].id, "fleet_ctl_dead", "the last-resort rung failing must be the top-shown alarm");
}

#[test]
fn an_induced_failure_recovering_mid_stream_renders_healthy_again() {
    // Narrative: a rung that failed at one moment recovers at the next
    // — the render function is pure and stateless, so feeding it the
    // "recovered" state must render exactly as if it had never failed.
    let contract = hermes_rungs::contract().expect("valid");
    let failed = RungsState {
        rungs: vec![RungStatus::new(Rung::Pv2Uds, false, 2)],
        staleness: Staleness::Fresh,
    };
    let recovered = RungsState {
        rungs: vec![RungStatus::new(Rung::Pv2Uds, true, 2)],
        staleness: Staleness::Fresh,
    };
    let failed_frame = hermes_rungs::render(&contract, &failed).expect("valid");
    let recovered_frame = hermes_rungs::render(&contract, &recovered).expect("valid");
    assert!(!failed_frame.alarms.shown.is_empty());
    assert!(recovered_frame.alarms.shown.is_empty());
    assert_eq!(recovered_frame.rows[0].color, Color::DimWhite);
}

// ── stale-never-green property: sweep every module's fixtures forced Stale ──

#[test]
fn stale_hermes_rungs_never_renders_a_color_whose_name_contains_green() {
    for mut state in [hermes_rungs::fixture_healthy(), hermes_rungs::fixture_degraded(), hermes_rungs::fixture_flood()] {
        state.staleness = Staleness::Stale;
        let contract = hermes_rungs::contract().expect("valid");
        let frame = hermes_rungs::render(&contract, &state).expect("valid");
        assert!(!frame.headline_color.as_str().contains("green"));
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty(), "a stale frame must suppress alarms entirely");
    }
}

#[test]
fn stale_hermes_bridges_never_renders_a_color_whose_name_contains_green() {
    for mut state in [hermes_bridges::fixture_healthy(), hermes_bridges::fixture_degraded(), hermes_bridges::fixture_flood()]
    {
        state.staleness = Staleness::Stale;
        let contract = hermes_bridges::contract().expect("valid");
        let frame = hermes_bridges::render(&contract, &state).expect("valid");
        assert!(!frame.headline_color.as_str().contains("green"));
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }
}

#[test]
fn stale_warden_consent_audit_never_renders_a_color_whose_name_contains_green() {
    for mut state in [
        warden_consent::fixture_healthy(),
        warden_consent::fixture_degraded(),
        warden_consent::fixture_flood(),
    ] {
        state.staleness = Staleness::Stale;
        let contract = warden_consent::contract().expect("valid");
        let frame = warden_consent::render(&contract, &state).expect("valid");
        assert!(!frame.headline_color.as_str().contains("green"));
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }
}

#[test]
fn stale_forces_grey_even_when_the_underlying_signal_is_the_most_severe_possible() {
    // The single worst-case Hermes rungs state (every rung dead, including
    // fleet-ctl) must still render Grey, never Red, once stale.
    let contract = hermes_rungs::contract().expect("valid");
    let mut state = hermes_rungs::fixture_flood();
    state.staleness = Staleness::Stale;
    let frame = hermes_rungs::render(&contract, &state).expect("valid");
    assert_eq!(frame.headline_color, Color::Grey);
    assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
}

#[test]
fn stale_forces_grey_even_over_a_violet_armed_action_headline() {
    // Warden's own Violet-headline case is the one most likely to leak a
    // non-degraded color through a staleness bug; pin it explicitly.
    let contract = warden_consent::contract().expect("valid");
    let mut state = warden_consent::fixture_degraded();
    assert_eq!(
        warden_consent::render(&contract, &state).expect("valid").headline_color,
        Color::Violet,
        "sanity: the fresh fixture really is Violet before staleness forces it"
    );
    state.staleness = Staleness::Stale;
    let frame = warden_consent::render(&contract, &state).expect("valid");
    assert_eq!(frame.headline_color, Color::Grey);
}

// ── at-scale sweeps (no proptest dependency in this crate; manual sweep) ────

#[test]
fn hermes_rungs_sweep_of_every_dead_count_zero_through_four_never_panics_and_stays_bounded() {
    let contract = hermes_rungs::contract().expect("valid");
    for dead_count in 0..=4 {
        let rungs: Vec<RungStatus> = Rung::ALL
            .into_iter()
            .enumerate()
            .map(|(i, rung)| RungStatus::new(rung, i >= dead_count, 0))
            .collect();
        let state = RungsState { rungs, staleness: Staleness::Fresh };
        let frame = hermes_rungs::render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.len() <= 3, "dead_count={dead_count}");
        assert_eq!(frame.rows.len(), 4, "dead_count={dead_count}");
    }
}

#[test]
fn hermes_bridges_sweep_of_every_open_count_zero_through_eight_never_panics_and_stays_bounded() {
    let contract = hermes_bridges::contract().expect("valid");
    for open_count in 0..=8 {
        let bridges: Vec<BridgeStatus> = BridgeId::ALL
            .into_iter()
            .enumerate()
            .map(|(i, bridge)| {
                let breaker = if i < open_count {
                    BreakerState::Open { elapsed_since_open: std::time::Duration::ZERO }
                } else {
                    BreakerState::closed()
                };
                BridgeStatus::new(bridge, breaker, Some(10))
            })
            .collect();
        let state = BridgesState { bridges, staleness: Staleness::Fresh };
        let frame = hermes_bridges::render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.len() <= 3, "open_count={open_count}");
        assert_eq!(frame.rows.len(), 8, "open_count={open_count}");
    }
}

#[test]
fn warden_consent_audit_sweep_of_growing_event_counts_never_panics_and_stays_bounded() {
    let contract = warden_consent::contract().expect("valid");
    for n in [0_usize, 1, 5, 9, 10, 25, 100, 500] {
        let events: Vec<ConsentAuditRow> = (0..n)
            .map(|i| ConsentAuditRow {
                decision_id: format!("d-{i}"),
                bay_id: "bay-orchestrator".to_string(),
                permission_class: PermissionClass::Read,
                decision: "auto".to_string(),
                reason: None,
            })
            .collect();
        let state = ConsentAuditState { events, coverage: None, staleness: Staleness::Fresh };
        let frame = warden_consent::render(&contract, &state).expect("valid");
        assert!(frame.rows.len() <= 9, "n={n}");
        assert!(frame.alarms.shown.len() <= 3, "n={n}");
    }
}

#[test]
fn warden_consent_audit_sweep_of_refused_ratios_reddens_exactly_when_any_refusal_present() {
    let contract = warden_consent::contract().expect("valid");
    for refused_count in 0..=5 {
        let mut events: Vec<ConsentAuditRow> = (0..refused_count)
            .map(|i| ConsentAuditRow {
                decision_id: format!("r-{i}"),
                bay_id: "bay-watcher".to_string(),
                permission_class: PermissionClass::ProcessControl,
                decision: "refused".to_string(),
                reason: Some("blocked".to_string()),
            })
            .collect();
        events.push(ConsentAuditRow {
            decision_id: "auto-0".to_string(),
            bay_id: "bay-orchestrator".to_string(),
            permission_class: PermissionClass::Read,
            decision: "auto".to_string(),
            reason: None,
        });
        let state = ConsentAuditState {
            events,
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Covered { event: "e".to_string() }])),
            staleness: Staleness::Fresh,
        };
        let frame = warden_consent::render(&contract, &state).expect("valid");
        let expected_color = if refused_count > 0 { Color::Red } else { Color::DimWhite };
        assert_eq!(frame.headline_color, expected_color, "refused_count={refused_count}");
    }
}

// ── determinism (pure state -> frame law) ───────────────────────────────────

#[test]
fn hermes_rungs_render_is_deterministic_across_repeated_calls() {
    let contract = hermes_rungs::contract().expect("valid");
    let state = hermes_rungs::fixture_flood();
    let first = hermes_rungs::render(&contract, &state).expect("valid");
    let second = hermes_rungs::render(&contract, &state).expect("valid");
    assert_eq!(first, second);
}

#[test]
fn hermes_bridges_render_is_deterministic_across_repeated_calls() {
    let contract = hermes_bridges::contract().expect("valid");
    let state = hermes_bridges::fixture_flood();
    let first = hermes_bridges::render(&contract, &state).expect("valid");
    let second = hermes_bridges::render(&contract, &state).expect("valid");
    assert_eq!(first, second);
}

#[test]
fn warden_consent_audit_render_is_deterministic_across_repeated_calls() {
    let contract = warden_consent::contract().expect("valid");
    let state = warden_consent::fixture_flood();
    let first = warden_consent::render(&contract, &state).expect("valid");
    let second = warden_consent::render(&contract, &state).expect("valid");
    assert_eq!(first, second);
}

// ── cross-module quiet/attention consistency ────────────────────────────────

#[test]
fn every_module_healthy_fixture_is_quiet_dark() {
    let rungs_contract = hermes_rungs::contract().expect("valid");
    let bridges_contract = hermes_bridges::contract().expect("valid");
    let consent_contract = warden_consent::contract().expect("valid");

    let rungs_frame = hermes_rungs::render(&rungs_contract, &hermes_rungs::fixture_healthy()).expect("valid");
    let bridges_frame = hermes_bridges::render(&bridges_contract, &hermes_bridges::fixture_healthy()).expect("valid");
    let consent_frame = warden_consent::render(&consent_contract, &warden_consent::fixture_healthy()).expect("valid");

    assert!(rungs_frame.is_quiet());
    assert!(bridges_frame.is_quiet());
    assert!(consent_frame.is_quiet());
}

#[test]
fn every_module_flood_fixture_collapses_to_at_most_the_alarm_budget() {
    let rungs_contract = hermes_rungs::contract().expect("valid");
    let bridges_contract = hermes_bridges::contract().expect("valid");
    let consent_contract = warden_consent::contract().expect("valid");

    let rungs_frame = hermes_rungs::render(&rungs_contract, &hermes_rungs::fixture_flood()).expect("valid");
    let bridges_frame = hermes_bridges::render(&bridges_contract, &hermes_bridges::fixture_flood()).expect("valid");
    let consent_frame = warden_consent::render(&consent_contract, &warden_consent::fixture_flood()).expect("valid");

    for frame in [&rungs_frame, &bridges_frame, &consent_frame] {
        assert!(frame.alarms.shown.len() <= 3);
    }
    // Every one of this fiber's three flood fixtures was designed to fire
    // exactly four alarms (one over the 3-alarm budget), collapsing to
    // exactly one suppressed entry apiece.
    assert_eq!(rungs_frame.alarms.suppressed_count, 1);
    assert_eq!(bridges_frame.alarms.suppressed_count, 1);
    assert_eq!(consent_frame.alarms.suppressed_count, 1);
}

// ── honest partiality: no module ever pads a short report up to a fixed N ───

#[test]
fn no_module_pads_a_partial_report_to_its_maximum_known_cardinality() {
    let rungs_contract = hermes_rungs::contract().expect("valid");
    let one_rung = RungsState { rungs: vec![RungStatus::new(Rung::AtuinKv, true, 0)], staleness: Staleness::Fresh };
    let rungs_frame = hermes_rungs::render(&rungs_contract, &one_rung).expect("valid");
    assert_eq!(rungs_frame.rows.len(), 1, "one known rung must never be padded to four");

    let bridges_contract = hermes_bridges::contract().expect("valid");
    let one_bridge = BridgesState {
        bridges: vec![BridgeStatus::new(BridgeId::Wfe2, BreakerState::closed(), Some(30))],
        staleness: Staleness::Fresh,
    };
    let bridges_frame = hermes_bridges::render(&bridges_contract, &one_bridge).expect("valid");
    assert_eq!(bridges_frame.rows.len(), 1, "one known bridge must never be padded to eight");
}

// ── Warden's Violet is a deliberate, structural exception to quiet-dark ─────

#[test]
fn violet_is_the_only_non_dim_white_headline_color_that_still_counts_as_attention() {
    let contract = warden_consent::contract().expect("valid");
    let frame = warden_consent::render(&contract, &warden_consent::fixture_degraded()).expect("valid");
    assert_eq!(frame.headline_color, Color::Violet);
    assert!(frame.headline_color.is_attention_bearing());
    assert!(frame.has_attention());
}
