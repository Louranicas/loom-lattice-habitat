//! `status.substrate` aggregation (P5/T5.5, `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md`
//! §6, `SPEC_p5-ops-resolutions_LL20260707.md` §1): a server-side daemon
//! method aggregating the live probes (service health path-map, loom
//! registry surfaces, the four new P5 organs) into ONE `Response` — `lattice
//! status --json` mirrors that response exactly (no client-side reshaping).
//!
//! # Honest-probes law
//!
//! Every flag this module produces is either read from a live probe this
//! daemon has actually performed (the background prober's own
//! `fleet_vitals` sweep, read here — never re-probed synchronously inside
//! the RPC path) or from a real filesystem check performed at call time. A
//! dead service or an absent P5 substrate renders `"absent"`/`"degraded"`,
//! never a fabricated `"present"`/`"healthy"` (`DESIGN_P1.md` §1, extended
//! here to the P5 organs).
//!
//! # Composition, never re-minting
//!
//! The loom-registry probe composes [`ll_loom::gating::probe_registry`]
//! directly (T5.3's sealed, honest-on-absent-surfaces logic) rather than
//! re-implementing it; the service-health rows come from `crate::runtime`'s
//! own background sweep of [`crate::probes::SERVICE_PROFILES`] (read via the
//! `fleet_vitals` topic, never a second, parallel probing path started from
//! this module).
//!
//! # Boundary
//!
//! `ll-daemon` depends on `ll-loom` (already a production dependency for the
//! Socket API v1's contract/lifecycle types) but not on the three new P5
//! crates (`ll-just`/`ll-runbook`/`ll-fabric`) — their presence is therefore
//! reported via a plain filesystem probe (mirroring
//! [`ll_loom::gating::probe_loom_dependencies`]'s own "directory + expected
//! file" idiom), never by depending on or re-implementing their business
//! logic.

use std::path::Path;

use ll_loom::gating::{probe_registry, LoomSurface, SurfaceStatus, TierwrightProbe};
use serde_json::{json, Value};

use crate::hub::TopicHub;

/// The `lattice://` topic the daemon's own background prober
/// (`crate::runtime::spawn_probe_loop`) publishes service-health sweeps to.
/// Duplicated here as a private constant (rather than imported from
/// `crate::runtime`, whose own copy is private) since this module only ever
/// *reads* the topic via [`TopicHub::latest`] — it never republishes to it,
/// so this is not a second source of truth for the topic's contents, only
/// for its name.
const FLEET_VITALS_TOPIC: &str = "lattice://command/fleet_vitals";

/// Renders a [`SurfaceStatus`] as the small JSON shape every substrate flag
/// in this module's response shares: `{"state": "present"|"absent"|"degraded",
/// "detail": <string|null>}`.
fn surface_status_json(status: &SurfaceStatus) -> Value {
    match status {
        SurfaceStatus::Present { detail } => json!({"state": "present", "detail": detail}),
        SurfaceStatus::Absent => json!({"state": "absent", "detail": Value::Null}),
        SurfaceStatus::Degraded { reason } => json!({"state": "degraded", "detail": reason}),
    }
}

/// Probes `repo_root/crates/<crate_dir_name>` for a `Cargo.toml` — the same
/// present/absent/degraded idiom [`ll_loom::gating::probe_loom_dependencies`]
/// already establishes, applied here to a P5 crate this daemon does not
/// depend on.
fn probe_crate_dir(repo_root: &Path, crate_dir_name: &str) -> SurfaceStatus {
    let dir = repo_root.join("crates").join(crate_dir_name);
    if !dir.is_dir() {
        return SurfaceStatus::Absent;
    }
    if dir.join("Cargo.toml").is_file() {
        SurfaceStatus::Present {
            detail: format!("crates/{crate_dir_name}/Cargo.toml"),
        }
    } else {
        SurfaceStatus::Degraded {
            reason: format!("crates/{crate_dir_name} directory present but Cargo.toml missing"),
        }
    }
}

/// Probes `dir` for at least one entry whose file name ends with `suffix`
/// (e.g. `.pattern.md`, `.toml`). An absent directory is
/// [`SurfaceStatus::Absent`]; a directory present but containing zero
/// matching entries is [`SurfaceStatus::Degraded`] (found, but empty); an
/// unreadable directory (permissions) is also [`SurfaceStatus::Degraded`],
/// never silently treated as absent.
fn probe_dir_with_suffix(dir: &Path, suffix: &str, empty_reason: &str) -> SurfaceStatus {
    if !dir.is_dir() {
        return SurfaceStatus::Absent;
    }
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let count = entries
                .flatten()
                .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.ends_with(suffix)))
                .count();
            if count > 0 {
                SurfaceStatus::Present {
                    detail: format!("{count} *{suffix} file(s)"),
                }
            } else {
                SurfaceStatus::Degraded {
                    reason: empty_reason.to_string(),
                }
            }
        }
        Err(err) => SurfaceStatus::Degraded {
            reason: format!("unreadable: {err}"),
        },
    }
}

/// Reads `hub`'s latest `fleet_vitals` frame (published by the daemon's own
/// background prober — never re-probed here) and extracts the named
/// service's `state` string, if the frame exists and carries that row.
/// Returns `None` if the frame has never been published, or the named
/// service is absent from its `services` array — both honest "we don't
/// know yet" outcomes, never fabricated.
fn fleet_vitals_service_state(hub: &TopicHub, service_id: &str) -> Option<String> {
    let frame = hub.latest(FLEET_VITALS_TOPIC)?;
    let services = frame.payload.get("services")?.as_array()?;
    services.iter().find_map(|row| {
        if row.get("service").and_then(Value::as_str) == Some(service_id) {
            row.get("state").and_then(Value::as_str).map(str::to_string)
        } else {
            None
        }
    })
}

/// A [`TierwrightProbe`] adapter reading the `fleet_vitals` topic's most
/// recent `"tierwright"` row rather than opening a second, synchronous
/// network connection from inside the `status.substrate` RPC handler (the
/// daemon's own background prober already owns that job — composed, never
/// duplicated).
struct FleetVitalsTierwrightProbe<'a> {
    hub: &'a TopicHub,
}

impl TierwrightProbe for FleetVitalsTierwrightProbe<'_> {
    fn probe(&self) -> SurfaceStatus {
        match fleet_vitals_service_state(self.hub, "tierwright").as_deref() {
            Some("healthy") => SurfaceStatus::Present {
                detail: "tierwright /health reports healthy".to_string(),
            },
            Some(other) => SurfaceStatus::Degraded {
                reason: format!("tierwright /health reports '{other}'"),
            },
            None => SurfaceStatus::Absent,
        }
    }
}

/// Renders the `services` section: a mirror of the daemon's own
/// `fleet_vitals` frame (never re-probed), honestly `"known": false` when
/// the background prober has not swept even once yet (`probe_interval:
/// None`, or the daemon has only just started).
fn services_json(hub: &TopicHub) -> Value {
    match hub.latest(FLEET_VITALS_TOPIC) {
        Some(frame) => json!({
            "known": true,
            "frame_state": frame.state.wire_name(),
            "age_ms": frame.age_ms,
            "sequence": frame.sequence,
            "services": frame.payload.get("services").cloned().unwrap_or_else(|| json!([])),
        }),
        None => json!({
            "known": false,
            "frame_state": "unknown",
            "age_ms": Value::Null,
            "sequence": Value::Null,
            "services": [],
        }),
    }
}

/// Renders the `loom_registry` section by composing
/// [`probe_registry`] over `loom_registry_root` (the parent habitat
/// workspace, per `SPEC_p5-ops-resolutions_LL20260707.md`'s own convention
/// of rooting `bin/loom-*`/`loom-dependencies` one level up from this repo).
fn loom_registry_json(loom_registry_root: &Path, hub: &TopicHub) -> Value {
    let tierwright = FleetVitalsTierwrightProbe { hub };
    let report = probe_registry(loom_registry_root, &tierwright);
    json!({
        "bin_loom_cli": surface_status_json(report.status(LoomSurface::BinLoomCli)),
        "loom_dependencies": surface_status_json(report.status(LoomSurface::LoomDependencies)),
        "tierwright_kernel": surface_status_json(report.status(LoomSurface::TierwrightKernel)),
        "all_present": report.all_present(),
        "has_absent": report.has_absent(),
        "has_degraded": report.has_degraded(),
    })
}

/// Renders the `substrates` section: the four new P5 organs
/// (`ll_just`/`ll_runbook`/`ll_fabric`/`loom_registry`), each probed live —
/// never fabricated — against `repo_root` (this repo) and
/// `loom_registry_root` (the parent workspace).
fn substrates_json(repo_root: &Path, loom_registry_root: &Path, hub: &TopicHub) -> Value {
    let ll_just = probe_crate_dir(repo_root, "ll-just");
    let runbook_crate = probe_crate_dir(repo_root, "ll-runbook");
    let runbook_seed = probe_dir_with_suffix(
        &repo_root.join("runbooks"),
        ".toml",
        "runbooks/ present but no seed *.toml found",
    );
    let fabric_crate = probe_crate_dir(repo_root, "ll-fabric");
    let fabric_patterns = probe_dir_with_suffix(
        &repo_root.join(".lattice").join("fabric").join("patterns"),
        ".pattern.md",
        "patterns dir present but no *.pattern.md found",
    );
    json!({
        "ll_just": surface_status_json(&ll_just),
        "ll_runbook": {
            "crate": surface_status_json(&runbook_crate),
            "seed_runbooks": surface_status_json(&runbook_seed),
        },
        "ll_fabric": {
            "crate": surface_status_json(&fabric_crate),
            "patterns_dir": surface_status_json(&fabric_patterns),
        },
        "loom_registry": loom_registry_json(loom_registry_root, hub),
    })
}

/// Builds the `status.substrate` method's full `result` payload: the
/// service-health mirror (`services`) plus the four P5 organs
/// (`substrates`). This is the ONE aggregation surface `lattice status
/// --json` mirrors exactly — never reshaped downstream.
#[must_use]
pub fn build_substrate_response(hub: &TopicHub, repo_root: &Path, loom_registry_root: &Path) -> Value {
    json!({
        "services": services_json(hub),
        "substrates": substrates_json(repo_root, loom_registry_root, hub),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::{
        build_substrate_response, fleet_vitals_service_state, probe_crate_dir, probe_dir_with_suffix,
        substrates_json, surface_status_json, FleetVitalsTierwrightProbe,
    };
    use crate::hub::TopicHub;
    use crate::topics::FrameState;
    use ll_loom::gating::{SurfaceStatus, TierwrightProbe};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-daemon-substrate-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    // ---- surface_status_json ----------------------------------------------

    #[test]
    fn surface_status_json_present_carries_state_and_detail() {
        let value = surface_status_json(&SurfaceStatus::Present { detail: "found it".to_string() });
        assert_eq!(value["state"], "present");
        assert_eq!(value["detail"], "found it");
    }

    #[test]
    fn surface_status_json_absent_carries_null_detail() {
        let value = surface_status_json(&SurfaceStatus::Absent);
        assert_eq!(value["state"], "absent");
        assert!(value["detail"].is_null());
    }

    #[test]
    fn surface_status_json_degraded_carries_reason_as_detail() {
        let value = surface_status_json(&SurfaceStatus::Degraded { reason: "why".to_string() });
        assert_eq!(value["state"], "degraded");
        assert_eq!(value["detail"], "why");
    }

    #[test]
    fn surface_status_json_never_renders_a_healthy_or_green_state() {
        for status in [
            SurfaceStatus::Present { detail: String::new() },
            SurfaceStatus::Absent,
            SurfaceStatus::Degraded { reason: String::new() },
        ] {
            let value = surface_status_json(&status);
            let state = value["state"].as_str().expect("state is a string");
            assert_ne!(state, "healthy");
            assert_ne!(state, "green");
        }
    }

    // ---- probe_crate_dir ----------------------------------------------------

    #[test]
    fn probe_crate_dir_absent_when_crates_dir_missing() {
        let root = unique_dir("crate-absent");
        let status = probe_crate_dir(&root, "ll-just");
        assert_eq!(status, SurfaceStatus::Absent);
    }

    #[test]
    fn probe_crate_dir_absent_when_crate_subdir_missing() {
        let root = unique_dir("crate-subdir-absent");
        std::fs::create_dir_all(root.join("crates")).expect("create crates dir");
        let status = probe_crate_dir(&root, "ll-just");
        assert_eq!(status, SurfaceStatus::Absent);
    }

    #[test]
    fn probe_crate_dir_degraded_when_cargo_toml_missing() {
        let root = unique_dir("crate-degraded");
        std::fs::create_dir_all(root.join("crates").join("ll-just")).expect("create crate dir");
        let status = probe_crate_dir(&root, "ll-just");
        assert!(matches!(status, SurfaceStatus::Degraded { .. }));
    }

    #[test]
    fn probe_crate_dir_present_when_cargo_toml_exists() {
        let root = unique_dir("crate-present");
        let crate_dir = root.join("crates").join("ll-just");
        std::fs::create_dir_all(&crate_dir).expect("create crate dir");
        std::fs::write(crate_dir.join("Cargo.toml"), "[package]\nname=\"ll-just\"\n").expect("write Cargo.toml");
        let status = probe_crate_dir(&root, "ll-just");
        assert!(matches!(status, SurfaceStatus::Present { .. }));
    }

    #[test]
    fn probe_crate_dir_present_detail_names_the_crate() {
        let root = unique_dir("crate-detail");
        let crate_dir = root.join("crates").join("ll-fabric");
        std::fs::create_dir_all(&crate_dir).expect("create crate dir");
        std::fs::write(crate_dir.join("Cargo.toml"), "[package]\n").expect("write Cargo.toml");
        let status = probe_crate_dir(&root, "ll-fabric");
        let SurfaceStatus::Present { detail } = status else { panic!("expected present") };
        assert!(detail.contains("ll-fabric"));
    }

    // ---- probe_dir_with_suffix -----------------------------------------------

    #[test]
    fn probe_dir_with_suffix_absent_when_dir_missing() {
        let root = unique_dir("suffix-absent");
        let status = probe_dir_with_suffix(&root.join("runbooks"), ".toml", "empty");
        assert_eq!(status, SurfaceStatus::Absent);
    }

    #[test]
    fn probe_dir_with_suffix_degraded_when_no_matching_entries() {
        let root = unique_dir("suffix-degraded");
        let dir = root.join("runbooks");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("README.md"), "not a runbook").expect("write file");
        let status = probe_dir_with_suffix(&dir, ".toml", "no seed found");
        assert!(matches!(status, SurfaceStatus::Degraded { .. }));
    }

    #[test]
    fn probe_dir_with_suffix_present_when_matching_entries_exist() {
        let root = unique_dir("suffix-present");
        let dir = root.join("runbooks");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("stack-recover.toml"), "id = \"x\"").expect("write file");
        let status = probe_dir_with_suffix(&dir, ".toml", "no seed found");
        assert!(matches!(status, SurfaceStatus::Present { .. }));
    }

    #[test]
    fn probe_dir_with_suffix_counts_only_matching_entries() {
        let root = unique_dir("suffix-count");
        let dir = root.join("patterns");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("a.pattern.md"), "x").expect("write a");
        std::fs::write(dir.join("b.pattern.md"), "x").expect("write b");
        std::fs::write(dir.join("README.md"), "x").expect("write readme");
        std::fs::write(dir.join("pins.toml"), "x").expect("write pins");
        let status = probe_dir_with_suffix(&dir, ".pattern.md", "no patterns");
        let SurfaceStatus::Present { detail } = status else { panic!("expected present") };
        assert!(detail.contains('2'), "detail was: {detail}");
    }

    #[test]
    fn probe_dir_with_suffix_never_counts_a_readme_as_a_pattern() {
        let root = unique_dir("suffix-readme-only");
        let dir = root.join("patterns");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("README.md"), "x").expect("write readme");
        let status = probe_dir_with_suffix(&dir, ".pattern.md", "no patterns");
        assert!(matches!(status, SurfaceStatus::Degraded { .. }));
    }

    // ---- fleet_vitals_service_state -------------------------------------------

    #[test]
    fn fleet_vitals_service_state_none_when_never_published() {
        let hub = TopicHub::new();
        assert!(fleet_vitals_service_state(&hub, "tierwright").is_none());
    }

    #[test]
    fn fleet_vitals_service_state_reads_a_published_row() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "healthy"}]}),
        )
        .expect("valid topic");
        assert_eq!(fleet_vitals_service_state(&hub, "tierwright").as_deref(), Some("healthy"));
    }

    #[test]
    fn fleet_vitals_service_state_none_for_a_service_not_in_the_row_set() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "wfe", "state": "healthy"}]}),
        )
        .expect("valid topic");
        assert!(fleet_vitals_service_state(&hub, "tierwright").is_none());
    }

    #[test]
    fn fleet_vitals_service_state_none_when_payload_has_no_services_array() {
        let hub = TopicHub::new();
        hub.publish("lattice://command/fleet_vitals", FrameState::Live, json!({"nope": true})).expect("valid topic");
        assert!(fleet_vitals_service_state(&hub, "tierwright").is_none());
    }

    #[test]
    fn fleet_vitals_service_state_none_when_services_is_not_an_array() {
        let hub = TopicHub::new();
        hub.publish("lattice://command/fleet_vitals", FrameState::Live, json!({"services": "nope"})).expect("valid topic");
        assert!(fleet_vitals_service_state(&hub, "tierwright").is_none());
    }

    #[test]
    fn fleet_vitals_service_state_reads_the_latest_publish_not_a_stale_one() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "down"}]}),
        )
        .expect("valid topic");
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "healthy"}]}),
        )
        .expect("valid topic");
        assert_eq!(fleet_vitals_service_state(&hub, "tierwright").as_deref(), Some("healthy"));
    }

    // ---- FleetVitalsTierwrightProbe -------------------------------------------

    #[test]
    fn tierwright_probe_absent_when_never_published() {
        let hub = TopicHub::new();
        let probe = FleetVitalsTierwrightProbe { hub: &hub };
        assert_eq!(probe.probe(), SurfaceStatus::Absent);
    }

    #[test]
    fn tierwright_probe_present_when_fleet_vitals_reports_healthy() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "healthy"}]}),
        )
        .expect("valid topic");
        let probe = FleetVitalsTierwrightProbe { hub: &hub };
        assert!(matches!(probe.probe(), SurfaceStatus::Present { .. }));
    }

    #[test]
    fn tierwright_probe_degraded_when_fleet_vitals_reports_degraded() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "degraded"}]}),
        )
        .expect("valid topic");
        let probe = FleetVitalsTierwrightProbe { hub: &hub };
        assert!(matches!(probe.probe(), SurfaceStatus::Degraded { .. }));
    }

    #[test]
    fn tierwright_probe_degraded_when_fleet_vitals_reports_down() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "down"}]}),
        )
        .expect("valid topic");
        let probe = FleetVitalsTierwrightProbe { hub: &hub };
        // "down" is never fabricated present -- it must render a non-present status.
        assert!(!probe.probe().is_present());
    }

    #[test]
    fn tierwright_probe_never_fabricates_present_without_a_healthy_report() {
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": []}),
        )
        .expect("valid topic");
        let probe = FleetVitalsTierwrightProbe { hub: &hub };
        assert!(!probe.probe().is_present());
    }

    // ---- substrates_json -------------------------------------------------------

    #[test]
    fn substrates_json_reports_all_four_organs_when_repo_root_is_bare() {
        let repo_root = unique_dir("substrates-bare-repo");
        let loom_root = unique_dir("substrates-bare-loom");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["ll_just"]["state"], "absent");
        assert_eq!(value["ll_runbook"]["crate"]["state"], "absent");
        assert_eq!(value["ll_runbook"]["seed_runbooks"]["state"], "absent");
        assert_eq!(value["ll_fabric"]["crate"]["state"], "absent");
        assert_eq!(value["ll_fabric"]["patterns_dir"]["state"], "absent");
        assert_eq!(value["loom_registry"]["bin_loom_cli"]["state"], "absent");
        assert_eq!(value["loom_registry"]["loom_dependencies"]["state"], "absent");
        assert_eq!(value["loom_registry"]["tierwright_kernel"]["state"], "absent");
    }

    #[test]
    fn substrates_json_all_present_false_when_everything_is_bare() {
        let repo_root = unique_dir("substrates-all-present-false-repo");
        let loom_root = unique_dir("substrates-all-present-false-loom");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["loom_registry"]["all_present"], false);
        assert_eq!(value["loom_registry"]["has_absent"], true);
    }

    #[test]
    fn substrates_json_reports_ll_just_present_when_crate_scaffolded() {
        let repo_root = unique_dir("substrates-just-present-repo");
        let loom_root = unique_dir("substrates-just-present-loom");
        let crate_dir = repo_root.join("crates").join("ll-just");
        std::fs::create_dir_all(&crate_dir).expect("create crate dir");
        std::fs::write(crate_dir.join("Cargo.toml"), "[package]\n").expect("write Cargo.toml");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["ll_just"]["state"], "present");
    }

    #[test]
    fn substrates_json_reports_seed_runbooks_present_when_toml_files_exist() {
        let repo_root = unique_dir("substrates-runbooks-present-repo");
        let loom_root = unique_dir("substrates-runbooks-present-loom");
        let runbooks_dir = repo_root.join("runbooks");
        std::fs::create_dir_all(&runbooks_dir).expect("create runbooks dir");
        std::fs::write(runbooks_dir.join("stack-recover.toml"), "id = \"x\"").expect("write seed");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["ll_runbook"]["seed_runbooks"]["state"], "present");
    }

    #[test]
    fn substrates_json_reports_fabric_patterns_present_when_pattern_files_exist() {
        let repo_root = unique_dir("substrates-fabric-present-repo");
        let loom_root = unique_dir("substrates-fabric-present-loom");
        let patterns_dir = repo_root.join(".lattice").join("fabric").join("patterns");
        std::fs::create_dir_all(&patterns_dir).expect("create patterns dir");
        std::fs::write(patterns_dir.join("summarize.pattern.md"), "Summarize.").expect("write pattern");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["ll_fabric"]["patterns_dir"]["state"], "present");
    }

    #[test]
    fn substrates_json_loom_registry_reflects_bin_loom_cli_presence() {
        let repo_root = unique_dir("substrates-loom-bin-repo");
        let loom_root = unique_dir("substrates-loom-bin-loom");
        let bin_dir = loom_root.join("bin");
        std::fs::create_dir_all(&bin_dir).expect("create bin dir");
        std::fs::write(bin_dir.join("loom-cli"), "#!/bin/sh\n").expect("write bin");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["loom_registry"]["bin_loom_cli"]["state"], "present");
    }

    #[test]
    fn substrates_json_loom_registry_reflects_loom_dependencies_degraded() {
        let repo_root = unique_dir("substrates-loom-deps-degraded-repo");
        let loom_root = unique_dir("substrates-loom-deps-degraded-loom");
        std::fs::create_dir_all(loom_root.join("loom-dependencies")).expect("create dir");
        let hub = TopicHub::new();
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["loom_registry"]["loom_dependencies"]["state"], "degraded");
    }

    #[test]
    fn substrates_json_loom_registry_tierwright_present_from_fleet_vitals() {
        let repo_root = unique_dir("substrates-loom-tw-present-repo");
        let loom_root = unique_dir("substrates-loom-tw-present-loom");
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "healthy"}]}),
        )
        .expect("valid topic");
        let value = substrates_json(&repo_root, &loom_root, &hub);
        assert_eq!(value["loom_registry"]["tierwright_kernel"]["state"], "present");
    }

    // ---- build_substrate_response (top level) ---------------------------------

    #[test]
    fn build_substrate_response_has_services_and_substrates_top_level_keys() {
        let repo_root = unique_dir("top-keys-repo");
        let loom_root = unique_dir("top-keys-loom");
        let hub = TopicHub::new();
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert!(value.get("services").is_some());
        assert!(value.get("substrates").is_some());
    }

    #[test]
    fn build_substrate_response_services_known_false_before_any_sweep() {
        let repo_root = unique_dir("services-unknown-repo");
        let loom_root = unique_dir("services-unknown-loom");
        let hub = TopicHub::new();
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(value["services"]["known"], false);
        assert_eq!(value["services"]["frame_state"], "unknown");
        assert!(value["services"]["age_ms"].is_null());
        assert!(value["services"]["services"].as_array().expect("array").is_empty());
    }

    #[test]
    fn build_substrate_response_services_known_true_after_a_sweep() {
        let repo_root = unique_dir("services-known-repo");
        let loom_root = unique_dir("services-known-loom");
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "wfe2", "state": "healthy", "message": null, "latency_ms": 3}]}),
        )
        .expect("valid topic");
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(value["services"]["known"], true);
        assert_eq!(value["services"]["frame_state"], "live");
        assert!(value["services"]["age_ms"].as_u64().is_some());
        let rows = value["services"]["services"].as_array().expect("array");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["service"], "wfe2");
    }

    #[test]
    fn build_substrate_response_reflects_a_degraded_service_honestly() {
        let repo_root = unique_dir("services-degraded-repo");
        let loom_root = unique_dir("services-degraded-loom");
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Degraded,
            json!({"services": [{"service": "lcm", "state": "degraded", "message": "unhealthy body", "latency_ms": 12}]}),
        )
        .expect("valid topic");
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(value["services"]["frame_state"], "degraded");
        assert_eq!(value["services"]["services"][0]["state"], "degraded");
    }

    #[test]
    fn build_substrate_response_reflects_a_down_service_honestly_never_healthy() {
        let repo_root = unique_dir("services-down-repo");
        let loom_root = unique_dir("services-down-loom");
        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Down,
            json!({"services": [{"service": "tierwright", "state": "down", "message": "connection refused", "latency_ms": null}]}),
        )
        .expect("valid topic");
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(value["services"]["frame_state"], "down");
        assert_ne!(value["services"]["services"][0]["state"], "healthy");
    }

    #[test]
    fn build_substrate_response_is_deterministic_for_identical_inputs() {
        let repo_root = unique_dir("determinism-repo");
        let loom_root = unique_dir("determinism-loom");
        let hub = TopicHub::new();
        let a = build_substrate_response(&hub, &repo_root, &loom_root);
        let b = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(a, b);
    }

    #[test]
    fn build_substrate_response_serializes_to_a_json_object() {
        let repo_root = unique_dir("serialize-repo");
        let loom_root = unique_dir("serialize-loom");
        let hub = TopicHub::new();
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        let text = serde_json::to_string(&value).expect("serializes");
        assert!(text.starts_with('{'));
        let back: serde_json::Value = serde_json::from_str(&text).expect("round trips");
        assert_eq!(back, value);
    }

    #[test]
    fn build_substrate_response_never_emits_a_bare_healthy_flag_at_top_level() {
        // Structural guard: the aggregation must never fabricate a
        // top-level "healthy": true shortcut bypassing the honest
        // per-service/per-substrate probes.
        let repo_root = unique_dir("no-shortcut-repo");
        let loom_root = unique_dir("no-shortcut-loom");
        let hub = TopicHub::new();
        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert!(value.get("healthy").is_none());
        assert!(value.get("green").is_none());
    }

    #[test]
    fn build_substrate_response_full_organs_present_end_to_end() {
        let repo_root = unique_dir("full-e2e-repo");
        let loom_root = unique_dir("full-e2e-loom");
        for crate_name in ["ll-just", "ll-runbook", "ll-fabric"] {
            let dir = repo_root.join("crates").join(crate_name);
            std::fs::create_dir_all(&dir).expect("create crate dir");
            std::fs::write(dir.join("Cargo.toml"), "[package]\n").expect("write Cargo.toml");
        }
        std::fs::create_dir_all(repo_root.join("runbooks")).expect("create runbooks");
        std::fs::write(repo_root.join("runbooks").join("seed.toml"), "id=\"s\"").expect("write seed");
        let patterns_dir = repo_root.join(".lattice").join("fabric").join("patterns");
        std::fs::create_dir_all(&patterns_dir).expect("create patterns");
        std::fs::write(patterns_dir.join("summarize.pattern.md"), "Summarize.").expect("write pattern");
        std::fs::create_dir_all(loom_root.join("bin")).expect("create bin");
        std::fs::write(loom_root.join("bin").join("loom-cli"), "x").expect("write bin");
        let deps_dir = loom_root.join("loom-dependencies");
        std::fs::create_dir_all(&deps_dir).expect("create deps dir");
        std::fs::write(deps_dir.join("Cargo.toml"), "[workspace]\n").expect("write Cargo.toml");

        let hub = TopicHub::new();
        hub.publish(
            "lattice://command/fleet_vitals",
            FrameState::Live,
            json!({"services": [{"service": "tierwright", "state": "healthy"}]}),
        )
        .expect("valid topic");

        let value = build_substrate_response(&hub, &repo_root, &loom_root);
        assert_eq!(value["substrates"]["ll_just"]["state"], "present");
        assert_eq!(value["substrates"]["ll_runbook"]["crate"]["state"], "present");
        assert_eq!(value["substrates"]["ll_runbook"]["seed_runbooks"]["state"], "present");
        assert_eq!(value["substrates"]["ll_fabric"]["crate"]["state"], "present");
        assert_eq!(value["substrates"]["ll_fabric"]["patterns_dir"]["state"], "present");
        assert_eq!(value["substrates"]["loom_registry"]["all_present"], true);
    }
}
