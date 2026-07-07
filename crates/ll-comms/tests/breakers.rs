//! T4.3's acceptance test — GATE-LL-4 hermetic criterion #3
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4/§11): "breaker FSM
//! (Closed/Open/HalfOpen, 5/3/10) transition table fully covered; dead
//! service renders degraded, never green"; URL-validation at parse time
//! (ORAC BUG-033 designed out); hermetic lane = recorded-probe fixtures
//! (R-7), no live network; PV2 registration fixture round trip proven.
//! Bound spine `validation_cmd`: `cargo test -p ll-comms breakers` — every
//! test function below is prefixed `breakers_` so that filter reliably
//! selects this file's tests regardless of how `cargo test`'s substring
//! matching resolves across the crate's other integration-test binaries.
//!
//! Every test in this file drives [`ll_comms::bridges::BridgeClient`]
//! through [`ll_comms::bridges::RecordedProbe`] or
//! [`ll_comms::bridges::RecordedPv2Fixture`] — **no live socket is ever
//! opened in this file**, matching the hermetic-lane law.

use std::time::Duration;

use ll_comms::blackboard::BlackboardStore;
use ll_comms::bridges::{
    all_default_clients, apply_registration_outcome, register_and_record, BreakerState, BridgeClient, BridgeId,
    BridgeUrlError, HealthState, ProbeOutcome, Pv2RegistrationOutcome, Pv2RegistrationRequest, RecordedProbe,
    RecordedPv2Fixture, COOLDOWN, FAILURE_THRESHOLD, SUCCESS_THRESHOLD,
};
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};

// ---- breaker FSM transition table, fully covered through BridgeClient --------------

#[test]
fn breakers_closed_stays_closed_below_the_failure_threshold_through_bridge_client() {
    let mut client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..(FAILURE_THRESHOLD - 1) {
        probe.push_outcome(BridgeId::Orac, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    let mut last = HealthState::Unknown;
    for _ in 0..(FAILURE_THRESHOLD - 1) {
        last = client.probe_with(&mut probe);
    }
    assert!(client.breaker().is_closed());
    assert_eq!(last, HealthState::Degraded, "still below threshold, but a failed probe is never healthy");
}

#[test]
fn breakers_closed_trips_open_at_exactly_the_failure_threshold_through_bridge_client() {
    let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Pv2, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    assert!(client.breaker().is_open());
}

#[test]
fn breakers_open_stays_open_before_cooldown_elapses() {
    let mut client = BridgeClient::default_for(BridgeId::Synthex).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Synthex, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    client.tick(COOLDOWN.checked_sub(Duration::from_millis(1)).expect("cooldown exceeds 1ms"));
    assert!(client.breaker().is_open());
}

#[test]
fn breakers_open_transitions_to_half_open_at_the_cooldown_boundary() {
    let mut client = BridgeClient::default_for(BridgeId::Wfe).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Wfe, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    client.tick(COOLDOWN);
    assert!(client.breaker().is_half_open());
}

#[test]
fn breakers_half_open_closes_after_three_consecutive_successes_through_bridge_client() {
    let mut client = BridgeClient::default_for(BridgeId::Wfe2).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Wfe2, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    for _ in 0..SUCCESS_THRESHOLD {
        probe.push_outcome(BridgeId::Wfe2, ProbeOutcome::Healthy { latency_ms: 4 });
    }
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    client.tick(COOLDOWN);
    assert!(client.breaker().is_half_open());
    let mut last = HealthState::Unknown;
    for _ in 0..SUCCESS_THRESHOLD {
        last = client.probe_with(&mut probe);
    }
    assert!(client.breaker().is_closed());
    assert_eq!(last, HealthState::Healthy);
}

#[test]
fn breakers_half_open_reopens_immediately_on_any_failure_through_bridge_client() {
    let mut client = BridgeClient::default_for(BridgeId::Lcm).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Lcm, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    probe.push_outcome(BridgeId::Lcm, ProbeOutcome::Healthy { latency_ms: 1 });
    probe.push_outcome(BridgeId::Lcm, ProbeOutcome::Unreachable { reason: "flaky".to_string() });
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    client.tick(COOLDOWN);
    assert!(client.breaker().is_half_open());
    client.probe_with(&mut probe); // one success (1 of 3)
    assert!(client.breaker().is_half_open());
    let state = client.probe_with(&mut probe); // then a failure: must reopen immediately
    assert!(client.breaker().is_open());
    assert_eq!(state, HealthState::Degraded);
}

#[test]
fn breakers_full_cycle_ends_healthy_and_matches_a_direct_breaker_state_replay() {
    let mut client = BridgeClient::default_for(BridgeId::Tierwright).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Tierwright, ProbeOutcome::Unreachable { reason: "down".to_string() });
    }
    for _ in 0..SUCCESS_THRESHOLD {
        probe.push_outcome(BridgeId::Tierwright, ProbeOutcome::Healthy { latency_ms: 2 });
    }

    let mut direct = BreakerState::closed();
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
        direct = direct.on_failure();
    }
    assert_eq!(client.breaker(), direct);
    client.tick(COOLDOWN);
    direct = direct.tick(COOLDOWN);
    assert_eq!(client.breaker(), direct);
    for _ in 0..SUCCESS_THRESHOLD {
        client.probe_with(&mut probe);
        direct = direct.on_success();
    }
    assert_eq!(client.breaker(), direct);
    assert!(client.breaker().is_closed());
}

// ---- dead-service-degraded law -------------------------------------------------------

#[test]
fn breakers_a_dead_service_renders_degraded_never_green_across_every_bridge() {
    for bridge in BridgeId::ALL {
        let mut client = BridgeClient::default_for(bridge).expect("valid");
        let mut probe = RecordedProbe::new();
        for _ in 0..(FAILURE_THRESHOLD * 3) {
            probe.push_outcome(bridge, ProbeOutcome::Unreachable { reason: "dead".to_string() });
        }
        for _ in 0..(FAILURE_THRESHOLD * 3) {
            let state = client.probe_with(&mut probe);
            assert_eq!(state, HealthState::Degraded, "bridge {bridge} rendered non-degraded while dead");
        }
        let row = client.to_service_health_row();
        assert_eq!(row.state, "degraded", "bridge {bridge}'s persisted row must never fabricate healthy");
        assert_eq!(row.breaker_state, "open");
    }
}

#[test]
fn breakers_a_dead_service_persisted_row_is_readable_back_as_degraded() {
    let store = BlackboardStore::new();
    let mut client = BridgeClient::default_for(BridgeId::Me).expect("valid");
    let mut probe = RecordedProbe::new();
    for _ in 0..FAILURE_THRESHOLD {
        probe.push_outcome(BridgeId::Me, ProbeOutcome::Unreachable { reason: "dead".to_string() });
    }
    for _ in 0..FAILURE_THRESHOLD {
        client.probe_with(&mut probe);
    }
    client.persist(&store);
    let row = store.get_service_health("me").expect("row persisted");
    assert_eq!(row.state, "degraded");
}

#[test]
fn breakers_an_unscripted_bridge_is_honestly_unreachable_not_fabricated_healthy() {
    let mut client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
    let mut probe = RecordedProbe::new(); // no script at all for orac
    let state = client.probe_with(&mut probe);
    assert_eq!(state, HealthState::Degraded);
}

// ---- URL-validation at parse (ORAC BUG-033 designed out) ----------------------------

#[test]
fn breakers_every_bridge_rejects_a_raw_host_port_string_at_construction() {
    for bridge in BridgeId::ALL {
        let raw = format!("localhost:{}", bridge.default_port());
        let err = BridgeClient::new(bridge, &raw).expect_err("must reject raw host:port at construction");
        assert!(matches!(err, BridgeUrlError::MissingScheme(_)));
    }
}

#[test]
fn breakers_every_bridge_accepts_its_own_well_formed_default_url() {
    for bridge in BridgeId::ALL {
        let raw = format!("http://localhost:{}", bridge.default_port());
        assert!(BridgeClient::new(bridge, &raw).is_ok());
    }
}

#[test]
fn breakers_url_rejection_happens_before_any_probe_is_ever_attempted() {
    // A rejected construction never yields a BridgeClient at all -- there is
    // no code path where a probe could be attempted against an unvalidated
    // URL. This is a structural (type-level) guarantee, asserted here by
    // simply confirming construction fails outright.
    let result = BridgeClient::new(BridgeId::Me, "me:8180");
    assert!(result.is_err());
}

#[test]
fn breakers_all_default_clients_are_individually_constructible_and_all_start_unknown() {
    let clients = all_default_clients().expect("all default urls parse");
    assert_eq!(clients.len(), 8);
    for client in &clients {
        assert_eq!(client.health_state(), HealthState::Unknown);
        assert!(client.breaker().is_closed());
    }
}

// ---- PV2 registration fixture round trip (gap-11, F6) --------------------------------

#[test]
fn breakers_pv2_registration_accepted_round_trip_yields_healthy_breaker() {
    let mut fixture = RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Accepted { sphere_id: "sphere-1".to_string() }]);
    let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let request = Pv2RegistrationRequest::habitat("sphere-1", "bay-1", "pane-1");
    let (outcome, state) = register_and_record(&mut fixture, &mut client, &request);
    assert!(outcome.is_accepted());
    assert_eq!(state, HealthState::Healthy);
    assert!(client.breaker().is_closed());
    assert_eq!(fixture.submitted_requests(), &[request]);
}

#[test]
fn breakers_pv2_registration_rejected_round_trip_degrades_but_does_not_immediately_open() {
    let mut fixture = RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Rejected { reason: "bay unknown".to_string() }]);
    let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let request = Pv2RegistrationRequest::habitat("sphere-2", "bay-x", "pane-1");
    let (outcome, state) = register_and_record(&mut fixture, &mut client, &request);
    assert!(!outcome.is_accepted());
    assert_eq!(state, HealthState::Degraded);
    assert!(client.breaker().is_closed(), "a single rejection is below the 5-failure trip threshold");
}

#[test]
fn breakers_pv2_registration_five_rejections_trip_the_same_breaker_as_a_health_probe() {
    let mut fixture = RecordedPv2Fixture::new().with_script(vec![
        Pv2RegistrationOutcome::Rejected { reason: "no".to_string() },
        Pv2RegistrationOutcome::Rejected { reason: "no".to_string() },
        Pv2RegistrationOutcome::Rejected { reason: "no".to_string() },
        Pv2RegistrationOutcome::Rejected { reason: "no".to_string() },
        Pv2RegistrationOutcome::Rejected { reason: "no".to_string() },
    ]);
    let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let request = Pv2RegistrationRequest::habitat("sphere-3", "bay-1", "pane-1");
    for _ in 0..5 {
        register_and_record(&mut fixture, &mut client, &request);
    }
    assert!(client.breaker().is_open());
}

#[test]
fn breakers_pv2_registration_exhausted_fixture_never_fabricates_acceptance() {
    let mut fixture = RecordedPv2Fixture::new();
    let mut client = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let request = Pv2RegistrationRequest::habitat("sphere-4", "bay-1", "pane-1");
    let (outcome, state) = register_and_record(&mut fixture, &mut client, &request);
    assert!(!outcome.is_accepted());
    assert_eq!(state, HealthState::Degraded);
}

#[test]
fn breakers_pv2_registration_via_apply_registration_outcome_directly_matches_register_and_record() {
    let mut via_helper = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let outcome = Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() };
    let state_a = apply_registration_outcome(&mut via_helper, &outcome);

    let mut via_sink = BridgeClient::default_for(BridgeId::Pv2).expect("valid");
    let mut fixture = RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() }]);
    let request = Pv2RegistrationRequest::habitat("s", "b", "p");
    let (_, state_b) = register_and_record(&mut fixture, &mut via_sink, &request);

    assert_eq!(state_a, state_b);
    assert_eq!(via_helper.breaker(), via_sink.breaker());
}

// ---- registry-wide sanity ------------------------------------------------------------

#[test]
fn breakers_registry_wide_persistence_keeps_every_bridge_isolated() {
    let store = BlackboardStore::new();
    let mut clients = all_default_clients().expect("all defaults parse");
    for (index, client) in clients.iter_mut().enumerate() {
        if index % 2 == 0 {
            client.record_outcome(ProbeOutcome::Healthy { latency_ms: 5 });
        } else {
            for _ in 0..FAILURE_THRESHOLD {
                client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
            }
        }
        client.persist(&store);
    }
    assert_eq!(store.service_health_count(), 8);
    for (index, client) in clients.iter().enumerate() {
        let row = store.get_service_health(client.bridge().as_str()).expect("row persisted");
        if index % 2 == 0 {
            assert_eq!(row.state, "healthy");
        } else {
            assert_eq!(row.state, "degraded");
        }
    }
}

#[test]
fn breakers_me_bridge_uses_the_api_health_path_lesson_in_its_bridge_id() {
    // Mechanical regression pin for the cc-health lesson this whole registry
    // is built to never repeat: only `me` uses `/api/health`.
    assert_eq!(BridgeId::Me.health_path(), "/api/health");
    for bridge in BridgeId::ALL {
        if bridge != BridgeId::Me {
            assert_eq!(bridge.health_path(), "/health");
        }
    }
}

// ---- property test: HealthState is Healthy iff last outcome Healthy AND breaker closed ---

fn any_outcome() -> impl Strategy<Value = ProbeOutcome> {
    prop_oneof![
        (0_u64..500).prop_map(|latency_ms| ProbeOutcome::Healthy { latency_ms }),
        Just(ProbeOutcome::Unreachable { reason: "scripted".to_string() }),
    ]
}

proptest! {
    #[test]
    fn breakers_health_state_law_holds_over_arbitrary_outcome_sequences(
        outcomes in proptest::collection::vec(any_outcome(), 0..40),
    ) {
        let mut client = BridgeClient::default_for(BridgeId::Orac).expect("valid");
        for outcome in outcomes {
            let was_healthy_probe = outcome.is_healthy();
            let state = client.record_outcome(outcome);
            let expected_healthy = was_healthy_probe && client.breaker().is_closed();
            prop_assert_eq!(state == HealthState::Healthy, expected_healthy);
            // The honesty law, restated as a property: Degraded or Unknown
            // must never coincide with a persisted row claiming "healthy".
            let row = client.to_service_health_row();
            if row.state == "healthy" {
                prop_assert!(expected_healthy);
            }
        }
    }

    #[test]
    fn breakers_breaker_never_reports_open_before_five_consecutive_failures(
        failure_run in 0_u32..(FAILURE_THRESHOLD - 1),
    ) {
        let mut client = BridgeClient::default_for(BridgeId::Wfe).expect("valid");
        for _ in 0..failure_run {
            client.record_outcome(ProbeOutcome::Unreachable { reason: "down".to_string() });
        }
        prop_assert!(!client.breaker().is_open());
    }
}
