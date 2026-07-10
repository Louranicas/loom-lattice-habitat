//! Integration tests for T5.3's loom workflow gating
//! (`ll_loom::gating` — the arc-gate, plan/draft lane, and registry probe)
//! over the crate's **public API only**, complementing `ll-loom`'s in-module
//! `gating` unit tests with a black-box, external-consumer perspective and
//! real reads of the vendored `tests/fixtures/loom_surfaces/**` fixture
//! tree (R-7).
//!
//! Every test function name below contains `gating` so this file's tests
//! are selected by the T5.3 validation command
//! (`cargo test -p ll-loom gating`), mirroring the same
//! filter-by-substring convention `tests/metabolize.rs` already documents
//! for its own file.
#![cfg(test)]

use std::path::{Path, PathBuf};

use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use ll_loom::gating::{
    probe_bin_loom_cli, probe_loom_dependencies, probe_registry, ArcGate, ArcGateRefusal, ArmingState,
    ArmingView, LoomPlan, LoomSurface, RecordedTierwrightProbe, StaticArmingView, SurfaceStatus,
    TierwrightProbe,
};
use ll_loom::{CapabilityFloor, LoomContract, LoomEnvelope, LoomIdentity, LoomType, ProofFloor};

const TS: &str = "2026-07-07T00:00:00Z";
const CAMPAIGN: &str = "ll-genesis";

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/loom_surfaces").join(rel)
}

fn identity(loom_id: &str, campaign: &str) -> LoomIdentity {
    LoomIdentity::new(loom_id, LoomType::SequentialStage, campaign, "forge-t5.3")
}

fn valid_contract_for(loom_id: &str, campaign: &str) -> LoomContract {
    LoomContract::new(
        "0.1.0",
        identity(loom_id, campaign),
        "c".repeat(64),
        CapabilityFloor::T1,
        ProofFloor::P2Behavioral,
        LoomEnvelope::LocalWrite,
        vec!["crates/ll-loom/src/**".to_string()],
    )
    .expect("valid contract")
}

fn valid_contract() -> LoomContract {
    valid_contract_for("loom-it-t5-3", CAMPAIGN)
}

fn valid_receipt() -> LatticeReceipt {
    LatticeReceipt::new(
        ReceiptId::new("receipt-it-t5-3").expect("valid id"),
        TS,
        "tester",
        "loom.run.complete",
        PermissionClass::ProcessControl,
        Verdict::Pass,
        vec![Evidence::new("kind", "value")],
    )
    .expect("valid receipt")
}

fn armed_view() -> StaticArmingView {
    StaticArmingView::new().with_state(CAMPAIGN, ArmingState::Armed)
}

// ---- ArcGate end-to-end, external-consumer perspective ----------------------

#[test]
fn gating_arc_gate_grants_run_token_when_armed_contract_valid_receipt_valid() {
    let token = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt());
    assert!(token.is_ok());
}

#[test]
fn gating_arc_gate_refuses_when_unarmed() {
    let view = StaticArmingView::new();
    let err = ArcGate::evaluate(&view, &valid_contract(), &valid_receipt()).expect_err("must refuse");
    assert!(err.is_unarmed());
}

#[test]
fn gating_arc_gate_refuses_when_contract_invalid() {
    let mut bad = valid_contract();
    bad.schema_version = "0.0.0".to_string();
    let err = ArcGate::evaluate(&armed_view(), &bad, &valid_receipt()).expect_err("must refuse");
    assert!(err.is_contract_invalid());
}

#[test]
fn gating_arc_gate_refuses_when_receipt_invalid() {
    let mut bad_receipt = valid_receipt();
    bad_receipt.action = String::new();
    let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
    assert!(err.is_receipt_schema_invalid());
}

#[test]
fn gating_arc_gate_confused_deputy_resistance_from_external_perspective() {
    // Arming an unrelated campaign must never grant a token for a contract
    // that actually belongs to a different, unarmed campaign.
    let view = StaticArmingView::new().with_state("some-other-campaign", ArmingState::Armed);
    let contract = valid_contract_for("loom-x", CAMPAIGN);
    let err = ArcGate::evaluate(&view, &contract, &valid_receipt()).expect_err("must refuse");
    assert_eq!(err, ArcGateRefusal::Unarmed { campaign: CAMPAIGN.to_string() });
}

#[test]
fn gating_arc_gate_refusal_display_contains_the_failing_campaign() {
    let err = ArcGate::evaluate(&StaticArmingView::new(), &valid_contract(), &valid_receipt())
        .expect_err("unarmed");
    assert!(err.to_string().contains(CAMPAIGN));
}

#[test]
fn gating_arc_gate_unarmed_error_never_leaks_the_contracts_genome_hash() {
    // Hygiene check: an Unarmed refusal must report only the campaign, not
    // internal contract fields (the genome_hash is not part of the arm
    // check and must not leak into an unrelated refusal's message).
    let contract = valid_contract();
    let genome_hash = contract.genome_hash.clone();
    let err = ArcGate::evaluate(&StaticArmingView::new(), &contract, &valid_receipt()).expect_err("unarmed");
    assert!(!err.to_string().contains(&genome_hash));
}

#[test]
fn gating_arc_gate_run_token_equality_from_external_perspective() {
    let a = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt()).expect("granted");
    let b = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt()).expect("granted");
    assert_eq!(a, b);
}

#[test]
fn gating_arc_gate_accepts_a_custom_external_arming_view_implementation() {
    struct AlwaysArmedFromOutside;
    impl ArmingView for AlwaysArmedFromOutside {
        fn arming_state(&self, _campaign: &str) -> ArmingState {
            ArmingState::Armed
        }
    }
    let view = AlwaysArmedFromOutside;
    assert!(ArcGate::evaluate(&view, &valid_contract(), &valid_receipt()).is_ok());
}

// ---- LoomPlan, external-consumer perspective --------------------------------

#[test]
fn gating_loom_plan_is_always_buildable_regardless_of_arming() {
    // Never-armed campaign; LoomPlan::draft must still succeed.
    let contract = valid_contract_for("loom-plan-only", "never-armed-campaign-xyz");
    let plan = LoomPlan::draft(&contract);
    assert_eq!(plan.campaign(), "never-armed-campaign-xyz");
}

#[test]
fn gating_loom_plan_getters_reflect_the_source_contract() {
    let contract = valid_contract_for("loom-getters", CAMPAIGN);
    let plan = LoomPlan::draft(&contract);
    assert_eq!(plan.loom_id(), "loom-getters");
    assert_eq!(plan.campaign(), CAMPAIGN);
    assert_eq!(plan.loom_type(), LoomType::SequentialStage);
    assert_eq!(plan.envelope(), LoomEnvelope::LocalWrite);
    assert!(plan.contract_valid());
}

#[test]
fn gating_loom_plan_reports_invalid_contract_honestly_without_refusing_to_build() {
    let mut contract = valid_contract();
    contract.schema = "tampered".to_string();
    let plan = LoomPlan::draft(&contract);
    assert!(!plan.contract_valid());
}

#[test]
fn gating_loom_plan_never_grants_a_run_token_by_construction() {
    // Structural proof (runtime companion to the module doc's compile_fail
    // doctest): LoomPlan's public API surface, exercised here, has no
    // method returning anything but plain getters -- there is no observable
    // side channel to a RunToken from outside the crate.
    let plan = LoomPlan::draft(&valid_contract());
    assert_eq!(plan.loom_id(), "loom-it-t5-3");
    assert_eq!(plan.campaign(), CAMPAIGN);
    // (Attempting `plan.execute()` or `RunToken::from(plan)` here would be
    // a compile error -- proven by the module doc's compile_fail doctests,
    // not repeatable at runtime.)
}

// ---- Registry probe: filesystem surfaces over real vendored fixtures -------

#[test]
fn gating_probe_bin_loom_cli_matches_full_presence_fixture_via_public_api() {
    let status = probe_bin_loom_cli(&fixture("full_presence"));
    assert!(status.is_present());
}

#[test]
fn gating_probe_bin_loom_cli_absent_for_the_absent_all_fixture() {
    assert!(probe_bin_loom_cli(&fixture("absent_all")).is_absent());
}

#[test]
fn gating_probe_bin_loom_cli_absent_when_bin_dir_has_only_unrelated_entries() {
    assert!(probe_bin_loom_cli(&fixture("bin_dir_no_loom_entries")).is_absent());
}

#[test]
fn gating_probe_loom_dependencies_present_for_full_presence_fixture() {
    assert!(probe_loom_dependencies(&fixture("full_presence")).is_present());
}

#[test]
fn gating_probe_loom_dependencies_degraded_for_missing_cargo_toml_fixture() {
    let status = probe_loom_dependencies(&fixture("degraded_loom_dependencies"));
    assert!(status.is_degraded());
}

#[test]
fn gating_probe_loom_dependencies_absent_when_the_path_is_a_plain_file() {
    assert!(probe_loom_dependencies(&fixture("loom_dependencies_is_file")).is_absent());
}

#[test]
fn gating_probe_bin_only_fixture_has_present_bin_and_absent_dependencies() {
    assert!(probe_bin_loom_cli(&fixture("bin_only")).is_present());
    assert!(probe_loom_dependencies(&fixture("bin_only")).is_absent());
}

// ---- Registry probe: TIERWRIGHT via real vendored fixture text files ------

#[test]
fn gating_recorded_tierwright_probe_reads_the_real_present_txt_fixture_file() {
    let content = std::fs::read_to_string(fixture("tierwright/present.txt")).expect("fixture readable");
    let probe = RecordedTierwrightProbe::from_fixture_str(&content);
    assert!(probe.probe().is_present());
}

#[test]
fn gating_recorded_tierwright_probe_reads_the_real_absent_txt_fixture_file() {
    let content = std::fs::read_to_string(fixture("tierwright/absent.txt")).expect("fixture readable");
    let probe = RecordedTierwrightProbe::from_fixture_str(&content);
    assert!(probe.probe().is_absent());
}

#[test]
fn gating_recorded_tierwright_probe_reads_the_real_degraded_txt_fixture_file() {
    let content = std::fs::read_to_string(fixture("tierwright/degraded.txt")).expect("fixture readable");
    let probe = RecordedTierwrightProbe::from_fixture_str(&content);
    match probe.probe() {
        SurfaceStatus::Degraded { reason } => assert_eq!(reason, "connection refused"),
        other => panic!("expected Degraded, got {other:?}"),
    }
}

#[test]
fn gating_recorded_tierwright_probe_reads_the_real_garbled_txt_fixture_as_degraded_never_present() {
    let content = std::fs::read_to_string(fixture("tierwright/garbled.txt")).expect("fixture readable");
    let probe = RecordedTierwrightProbe::from_fixture_str(&content);
    assert!(probe.probe().is_degraded(), "a garbled real fixture file must never parse to Present");
}

// ---- Registry probe: full end-to-end aggregation over vendored fixtures ----

#[test]
fn gating_registry_probe_end_to_end_over_full_presence_and_present_tierwright_fixture() {
    let tierwright_content = std::fs::read_to_string(fixture("tierwright/present.txt")).expect("readable");
    let tierwright = RecordedTierwrightProbe::from_fixture_str(&tierwright_content);
    let report = probe_registry(&fixture("full_presence"), &tierwright);
    assert!(report.all_present());
    assert!(!report.has_absent());
    assert!(!report.has_degraded());
}

#[test]
fn gating_registry_probe_end_to_end_over_absent_all_and_absent_tierwright_fixture() {
    let tierwright_content = std::fs::read_to_string(fixture("tierwright/absent.txt")).expect("readable");
    let tierwright = RecordedTierwrightProbe::from_fixture_str(&tierwright_content);
    let report = probe_registry(&fixture("absent_all"), &tierwright);
    assert!(!report.all_present());
    assert!(report.status(LoomSurface::BinLoomCli).is_absent());
    assert!(report.status(LoomSurface::LoomDependencies).is_absent());
    assert!(report.status(LoomSurface::TierwrightKernel).is_absent());
}

#[test]
fn gating_registry_probe_end_to_end_over_degraded_scenarios() {
    let tierwright_content = std::fs::read_to_string(fixture("tierwright/degraded.txt")).expect("readable");
    let tierwright = RecordedTierwrightProbe::from_fixture_str(&tierwright_content);
    let report = probe_registry(&fixture("degraded_loom_dependencies"), &tierwright);
    assert!(report.has_degraded());
    assert!(report.status(LoomSurface::LoomDependencies).is_degraded());
    assert!(report.status(LoomSurface::TierwrightKernel).is_degraded());
}

#[test]
fn gating_registry_probe_mixed_scenario_never_reports_all_present_falsely() {
    // full_presence's filesystem surfaces are both Present, but a garbled
    // TIERWRIGHT fixture must still sink the aggregate report's
    // all_present() to false -- the aggregation never lets two honest
    // greens paper over one dishonest/uncertain third surface.
    let tierwright_content = std::fs::read_to_string(fixture("tierwright/garbled.txt")).expect("readable");
    let tierwright = RecordedTierwrightProbe::from_fixture_str(&tierwright_content);
    let report = probe_registry(&fixture("full_presence"), &tierwright);
    assert!(report.status(LoomSurface::BinLoomCli).is_present());
    assert!(report.status(LoomSurface::LoomDependencies).is_present());
    assert!(!report.all_present());
    assert!(report.has_degraded());
}

#[test]
fn gating_registry_probe_status_accessor_matches_each_surface_independently() {
    let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Present {
        detail: "external-test fixture".to_string(),
    });
    let report = probe_registry(&fixture("bin_only"), &tierwright);
    assert!(report.status(LoomSurface::BinLoomCli).is_present());
    assert!(report.status(LoomSurface::LoomDependencies).is_absent());
    assert!(report.status(LoomSurface::TierwrightKernel).is_present());
}

// ---- Small supporting-type sanity checks (external perspective) -----------

#[test]
fn gating_static_arming_view_builder_chain_from_external_consumer_perspective() {
    let view = StaticArmingView::new()
        .with_state("campaign-a", ArmingState::Armed)
        .with_state("campaign-b", ArmingState::Unset);
    assert_eq!(view.arming_state("campaign-a"), ArmingState::Armed);
    assert_eq!(view.arming_state("campaign-b"), ArmingState::Unset);
    assert_eq!(view.arming_state("campaign-c-never-mentioned"), ArmingState::Unset);
}

#[test]
fn gating_loom_surface_all_iterates_exactly_three_distinct_kinds() {
    let names: Vec<&str> = LoomSurface::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&"bin_loom_cli"));
    assert!(names.contains(&"loom_dependencies"));
    assert!(names.contains(&"tierwright_kernel"));
}

#[test]
fn gating_surface_status_display_round_trips_through_public_api() {
    assert_eq!(SurfaceStatus::Absent.to_string(), "absent");
    assert_eq!(
        SurfaceStatus::Present { detail: "d".to_string() }.to_string(),
        "present (d)"
    );
    assert_eq!(
        SurfaceStatus::Degraded { reason: "r".to_string() }.to_string(),
        "degraded (r)"
    );
}
