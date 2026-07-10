//! `lattice model <verb>` — P7/T7.2 (`PLAN_loomlattice-habitat_20260705.md`
//! T7.2, `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2 P7-1): the model
//! registry (model → task-family → capability floor) + provider adapters
//! behind one trait + `route(task-family) -> model` + a route receipt.
//!
//! Like `cmd::just`/`cmd::runbook`/`cmd::fabric`/`cmd::profile`, this noun
//! never touches the daemon socket: it composes [`ll_router::registry`] /
//! [`ll_router::route`] / [`ll_router::receipt`]'s already-sealed library
//! API directly over the current working directory's optional
//! `.lattice/router/registry.toml` override file.
//!
//! `bin/lattice.rs`'s clap tree is a different fiber's lease at this build
//! phase (see `cmd::agent`'s own module docs for the identical precedent),
//! so this noun is reachable today only via `cmd::mod`'s own reachability
//! test, not yet via `lattice model ...` at the top level.
//!
//! `list`/`show` are read-only and mint no receipt. `route` ALWAYS mints a
//! `lattice.receipt.v1` receipt through [`ll_router::receipt::mint_route_receipt`]
//! regardless of outcome — a floor refusal mints a `Blocked` receipt (never
//! silently skipped, the same "an honest halt still gets a receipt" law
//! `cmd::runbook`'s `run` verb already established) and renders the typed
//! refusal's reason + next-action hint, never a bare failure message.
//!
//! This noun calls [`ll_router::route::route`] with
//! [`ll_router::route::RouterProfile::Standalone`] and no counsel source: no
//! live TIERWRIGHT (`:8201`) bridge is wired at this layer (that lands with
//! a later daemon-edge phase), matching `cmd::just`'s own precedent of
//! refusing to fabricate a live admission/counsel decision this layer does
//! not actually have.
//!
//! ## T7.4 (LLM-operability pack): error next-action hints
//!
//! `route`'s floor-refusal path already carries a structured
//! `next_action_hint` (see above) rendered via `"(hint: ...)"`. This audit
//! extends the SAME wording to `list`/`show`/`route`'s remaining usage-error
//! paths (a malformed override file, an unknown `model_id`, an unknown task
//! family) via [`crate::cmd::error_with_hint`] — every error this noun can
//! print now carries a concrete next step, never a bare failure.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{ReceiptChain, ReceiptId};
use ll_router::receipt::{mint_route_receipt, RouteOutcome};
use ll_router::registry::{load_overrides_from_path, CapabilityScore, ModelEntry, ModelRegistry, RegistryError, TaskFamily};
use ll_router::route::{route, RouterProfile};
use serde_json::json;

use crate::cmd::error_with_hint;
use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (unknown task family, unreadable registry
/// override file, unknown model id) — the same convention `cmd::just`/
/// `cmd::runbook`/`cmd::fabric`/`cmd::profile` already established.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The registry-override path this noun reads relative to its base
/// directory, if present: `.lattice/router/registry.toml` — the same
/// `.lattice/<noun>/...` convention `cmd::profile`'s `.lattice/keymap/
/// config.toml` already established.
const REGISTRY_OVERRIDE_RELATIVE_PATH: &str = ".lattice/router/registry.toml";

/// Next-action hint for a malformed `.lattice/router/registry.toml`
/// override file (fails to load at all).
const MALFORMED_OVERRIDE_HINT: &str = "fix or remove the malformed override file at \
                                        '.lattice/router/registry.toml' — the fixture registry \
                                        alone is always valid";

/// Next-action hint for `show` given a `model_id` absent from the registry.
const UNKNOWN_MODEL_ID_HINT: &str = "run `lattice model list` to see every known model_id";

/// Next-action hint for `route` given an unparseable task-family name.
const UNKNOWN_TASK_FAMILY_HINT: &str = "use one of: architecture, rust-edit, review, docs-graph, \
                                         shell-debug, privacy-local";

/// `lattice model <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ModelAction {
    /// List every model in the registry (fixture defaults, merged with any
    /// `.lattice/router/registry.toml` override), alongside every task
    /// family's current capability floor.
    List,
    /// Show one model's registry entry by id.
    Show {
        /// The model id to show.
        model_id: String,
    },
    /// Route a task family to a model via the capability-floored registry,
    /// minting a provenance receipt either way (a floor refusal mints a
    /// `Blocked` receipt, never a fabricated `Pass`).
    Route {
        /// The task family to route (e.g. `rust-edit`, `review`).
        task_family: String,
    },
}

/// Runs `lattice model <verb>` against the current working directory.
#[must_use]
pub fn run(json: bool, action: &ModelAction) -> ExitCode {
    run_with_dir(Path::new("."), json, action)
}

/// The base-directory-parameterized implementation (mirrors
/// `cmd::profile::run_with_dir`'s "no global chdir" law) this module's own
/// hermetic tests drive directly.
fn run_with_dir(base_dir: &Path, json: bool, action: &ModelAction) -> ExitCode {
    match action {
        ModelAction::List => run_list(base_dir, json),
        ModelAction::Show { model_id } => run_show(base_dir, json, model_id),
        ModelAction::Route { task_family } => run_route(base_dir, json, task_family),
    }
}

/// Loads [`ModelRegistry::default_fixture`], merging in
/// `<base_dir>/.lattice/router/registry.toml` if that file exists. A
/// missing override file is not an error (the fixture defaults stand
/// alone); any other read/parse/validation failure is.
fn load_registry(base_dir: &Path) -> Result<ModelRegistry, String> {
    let default_registry = ModelRegistry::default_fixture();
    let override_path = base_dir.join(REGISTRY_OVERRIDE_RELATIVE_PATH);
    match load_overrides_from_path(&override_path) {
        Ok(overrides) => Ok(default_registry.merge_overrides(overrides)),
        Err(RegistryError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => Ok(default_registry),
        Err(err) => Err(format!("failed to load '{}': {err}", override_path.display())),
    }
}

fn model_entry_json(entry: &ModelEntry) -> serde_json::Value {
    let scores: serde_json::Map<String, serde_json::Value> = TaskFamily::ALL
        .into_iter()
        .filter_map(|task_family| entry.score_for(task_family).map(|score| (task_family.as_str().to_string(), json!(score.value()))))
        .collect();
    json!({
        "model_id": entry.model_id(),
        "family": entry.family().as_str(),
        "benchmark_ts": entry.benchmark_ts(),
        "scores": scores,
    })
}

fn print_model_entry_human(entry: &ModelEntry) {
    println!("{} ({}) benchmark_ts={}", entry.model_id(), entry.family(), entry.benchmark_ts());
    for task_family in TaskFamily::ALL {
        if let Some(score) = entry.score_for(task_family) {
            println!("  {task_family}: {score}");
        }
    }
}

fn run_list(base_dir: &Path, json: bool) -> ExitCode {
    let registry = match load_registry(base_dir) {
        Ok(registry) => registry,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice model list", err, MALFORMED_OVERRIDE_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    if json {
        let models: Vec<serde_json::Value> = registry.entries().iter().map(model_entry_json).collect();
        let floors: serde_json::Map<String, serde_json::Value> = TaskFamily::ALL
            .into_iter()
            .filter_map(|task_family| registry.capability_floor(task_family).map(|floor| (task_family.as_str().to_string(), json!(floor.value()))))
            .collect();
        println!("{}", json!({"models": models, "floors": floors}));
    } else {
        for entry in registry.entries() {
            print_model_entry_human(entry);
        }
        println!("{} model(s) in the registry", registry.entries().len());
    }
    ExitCode::SUCCESS
}

fn run_show(base_dir: &Path, json: bool, model_id: &str) -> ExitCode {
    let registry = match load_registry(base_dir) {
        Ok(registry) => registry,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice model show", err, MALFORMED_OVERRIDE_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let Some(entry) = registry.find(model_id) else {
        eprintln!(
            "{}",
            error_with_hint(
                &format!("lattice model show: unknown model_id '{model_id}'"),
                "no matching registry entry",
                UNKNOWN_MODEL_ID_HINT
            )
        );
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    };
    if json {
        println!("{}", model_entry_json(entry));
    } else {
        print_model_entry_human(entry);
    }
    ExitCode::SUCCESS
}

/// Builds a fresh receipt id for a `model route` call, from the task
/// family and the current wall clock's compact digits.
fn fresh_receipt_id(task_family: &str, ts: &str) -> Result<ReceiptId, ll_core::CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-model-route-{}-{compact_ts}", sanitize_id_component(task_family)))
}

fn run_route(base_dir: &Path, json: bool, task_family_raw: &str) -> ExitCode {
    let registry = match load_registry(base_dir) {
        Ok(registry) => registry,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice model route", err, MALFORMED_OVERRIDE_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    run_route_over_registry(&registry, json, task_family_raw)
}

/// The registry-parameterized core of `route`, factored out so this
/// module's own tests can exercise the floor-refusal rendering path
/// directly (against e.g. [`ModelRegistry::empty`]) without needing to
/// contrive a filesystem override that defeats the fixture defaults'
/// full task-family coverage.
fn run_route_over_registry(registry: &ModelRegistry, json: bool, task_family_raw: &str) -> ExitCode {
    let task_family = match TaskFamily::parse(task_family_raw) {
        Ok(task_family) => task_family,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice model route", err, UNKNOWN_TASK_FAMILY_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let outcome = route(task_family, registry, RouterProfile::Standalone, None);
    let ts = now_rfc3339();
    let receipt_id = match fresh_receipt_id(task_family_raw, &ts) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("lattice model route: internal: failed to mint a receipt id: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice model route: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };

    match &outcome {
        Ok(decision) => match mint_route_receipt(&mut chain, RouteOutcome::Decided(decision), receipt_id, ts, CLI_ACTOR) {
            Ok(appended) => {
                let minted_id = chain.receipts()[appended.index].id.as_str().to_string();
                if json {
                    println!(
                        "{}",
                        json!({
                            "routed": true,
                            "task_family": decision.task_family.as_str(),
                            "model_id": decision.model_id,
                            "provider_family": decision.provider_family.as_str(),
                            "score": decision.score.value(),
                            "floor": decision.floor.value(),
                            "benchmark_ts": decision.benchmark_ts,
                            "counsel_applied": decision.counsel_applied,
                            "receipt_id": minted_id,
                        })
                    );
                } else {
                    println!(
                        "ROUTED '{}' -> {} (score={} floor={} counsel_applied={}) receipt_id={minted_id}",
                        decision.task_family, decision.model_id, decision.score, decision.floor, decision.counsel_applied
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("lattice model route: failed to mint receipt: {err}");
                ExitCode::FAILURE
            }
        },
        Err(refusal) => match mint_route_receipt(&mut chain, RouteOutcome::Refused(refusal), receipt_id, ts, CLI_ACTOR) {
            Ok(appended) => {
                let minted_id = chain.receipts()[appended.index].id.as_str().to_string();
                if json {
                    println!(
                        "{}",
                        json!({
                            "routed": false,
                            "task_family": refusal.task_family.as_str(),
                            "floor": refusal.floor.map(CapabilityScore::value),
                            "reason": refusal.reason,
                            "next_action_hint": refusal.next_action_hint,
                            "receipt_id": minted_id,
                        })
                    );
                } else {
                    println!(
                        "REFUSED '{}': {} (hint: {}) receipt_id={minted_id}",
                        refusal.task_family, refusal.reason, refusal.next_action_hint
                    );
                }
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("lattice model route: failed to mint refusal receipt: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_router::registry::{ModelEntry, ModelRegistry, ProviderFamily, TaskFamily};

    use super::{
        error_with_hint, fresh_receipt_id, load_registry, model_entry_json, run_route_over_registry, run_with_dir, ModelAction,
        MALFORMED_OVERRIDE_HINT, UNKNOWN_MODEL_ID_HINT, UNKNOWN_TASK_FAMILY_HINT, USAGE_ERROR_EXIT_CODE,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-model-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_override(dir: &std::path::Path, toml: &str) {
        let router_dir = dir.join(".lattice").join("router");
        fs::create_dir_all(&router_dir).expect("create override dir");
        fs::write(router_dir.join("registry.toml"), toml).expect("write override");
    }

    fn code_str(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(std::process::ExitCode::SUCCESS)
    }

    fn failure() -> String {
        code_str(std::process::ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    const CUSTOM_OVERRIDE: &str = r#"
        [[model]]
        model_id = "custom-fixture-model"
        family = "anthropic"
        benchmark_ts = "2026-06-01T00:00:00Z"

        [model.scores]
        rust-edit = 0.99
    "#;

    // ---- list ---------------------------------------------------------------

    #[test]
    fn list_succeeds_over_a_directory_with_no_override() {
        let dir = scratch_dir("list-no-override");
        let code = run_with_dir(&dir, false, &ModelAction::List);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn list_json_succeeds_over_a_directory_with_no_override() {
        let dir = scratch_dir("list-json-no-override");
        let code = run_with_dir(&dir, true, &ModelAction::List);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn list_succeeds_when_a_valid_override_file_is_present() {
        let dir = scratch_dir("list-with-override");
        write_override(&dir, CUSTOM_OVERRIDE);
        let code = run_with_dir(&dir, false, &ModelAction::List);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn list_fails_when_the_override_file_is_malformed() {
        let dir = scratch_dir("list-malformed-override");
        write_override(&dir, "not [ valid toml");
        let code = run_with_dir(&dir, false, &ModelAction::List);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn list_fails_when_the_override_file_has_an_unknown_family() {
        let dir = scratch_dir("list-unknown-family-override");
        write_override(&dir, &CUSTOM_OVERRIDE.replace("anthropic", "meta"));
        let code = run_with_dir(&dir, false, &ModelAction::List);
        assert_eq!(code_str(code), usage_error());
    }

    // ---- show -----------------------------------------------------------------

    #[test]
    fn show_succeeds_for_a_known_fixture_model_id() {
        let dir = scratch_dir("show-known");
        let code = run_with_dir(&dir, false, &ModelAction::Show { model_id: "claude-fixture-flagship".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_json_succeeds_for_a_known_fixture_model_id() {
        let dir = scratch_dir("show-known-json");
        let code = run_with_dir(&dir, true, &ModelAction::Show { model_id: "claude-fixture-flagship".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_fails_for_an_unknown_model_id() {
        let dir = scratch_dir("show-unknown");
        let code = run_with_dir(&dir, false, &ModelAction::Show { model_id: "ghost-model".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn show_succeeds_for_a_model_added_via_override() {
        let dir = scratch_dir("show-override-added");
        write_override(&dir, CUSTOM_OVERRIDE);
        let code = run_with_dir(&dir, false, &ModelAction::Show { model_id: "custom-fixture-model".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_fails_when_the_override_file_is_malformed() {
        let dir = scratch_dir("show-malformed-override");
        write_override(&dir, "not [ valid toml");
        let code = run_with_dir(&dir, false, &ModelAction::Show { model_id: "claude-fixture-flagship".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- route: success -------------------------------------------------------

    #[test]
    fn route_succeeds_for_a_known_task_family() {
        let dir = scratch_dir("route-ok");
        let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: "rust-edit".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn route_json_succeeds_for_a_known_task_family() {
        let dir = scratch_dir("route-ok-json");
        let code = run_with_dir(&dir, true, &ModelAction::Route { task_family: "review".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn route_succeeds_for_every_declared_task_family() {
        let dir = scratch_dir("route-every-family");
        for family in ["architecture", "rust-edit", "review", "docs-graph", "shell-debug", "privacy-local"] {
            let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: family.to_string() });
            assert_eq!(code_str(code), success(), "family={family}");
        }
    }

    #[test]
    fn route_fails_for_an_unknown_task_family_name() {
        let dir = scratch_dir("route-unknown-family");
        let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: "underwater-basket-weaving".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn route_fails_when_the_override_file_is_malformed() {
        let dir = scratch_dir("route-malformed-override");
        write_override(&dir, "not [ valid toml");
        let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: "rust-edit".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn route_over_a_registry_with_an_override_still_succeeds() {
        let dir = scratch_dir("route-with-override");
        write_override(&dir, CUSTOM_OVERRIDE);
        let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: "rust-edit".to_string() });
        assert_eq!(code_str(code), success());
    }

    // ---- route: floor refusal (spine acceptance: refusal path TESTED) ---------

    #[test]
    fn route_over_registry_reports_failure_for_a_refusal() {
        let registry = ModelRegistry::empty();
        let code = run_route_over_registry(&registry, false, "rust-edit");
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn route_over_registry_json_mode_reports_failure_for_a_refusal_too() {
        let registry = ModelRegistry::empty();
        let code = run_route_over_registry(&registry, true, "rust-edit");
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn route_over_registry_refusal_never_reports_success() {
        let registry = ModelRegistry::empty();
        for family in ["architecture", "rust-edit", "review", "docs-graph", "shell-debug", "privacy-local"] {
            let code = run_route_over_registry(&registry, false, family);
            assert_ne!(code_str(code), success(), "family={family}");
        }
    }

    #[test]
    fn route_over_registry_unknown_task_family_is_a_usage_error_even_over_an_empty_registry() {
        let registry = ModelRegistry::empty();
        let code = run_route_over_registry(&registry, false, "not-a-real-family");
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn route_over_registry_succeeds_against_the_default_fixture() {
        let registry = ModelRegistry::default_fixture();
        let code = run_route_over_registry(&registry, false, "rust-edit");
        assert_eq!(code_str(code), success());
    }

    // ---- ModelAction plumbing ---------------------------------------------------

    #[test]
    fn model_action_list_is_equatable() {
        assert_eq!(ModelAction::List, ModelAction::List);
    }

    #[test]
    fn model_action_show_carries_its_model_id() {
        let action = ModelAction::Show { model_id: "x".to_string() };
        let ModelAction::Show { model_id } = action else { panic!("expected Show") };
        assert_eq!(model_id, "x");
    }

    #[test]
    fn model_action_route_carries_its_task_family() {
        let action = ModelAction::Route { task_family: "review".to_string() };
        let ModelAction::Route { task_family } = action else { panic!("expected Route") };
        assert_eq!(task_family, "review");
    }

    #[test]
    fn model_action_variants_are_pairwise_distinct() {
        let list = ModelAction::List;
        let show = ModelAction::Show { model_id: "x".to_string() };
        let route = ModelAction::Route { task_family: "x".to_string() };
        assert_ne!(list, show);
        assert_ne!(list, route);
        assert_ne!(show, route);
    }

    #[test]
    fn model_action_is_debug_formattable_with_its_variant_name() {
        assert!(format!("{:?}", ModelAction::List).contains("List"));
        assert!(format!("{:?}", ModelAction::Show { model_id: "x".to_string() }).contains("Show"));
        assert!(format!("{:?}", ModelAction::Route { task_family: "x".to_string() }).contains("Route"));
    }

    #[test]
    fn model_action_clones_equal_to_itself() {
        for action in [ModelAction::List, ModelAction::Show { model_id: "x".to_string() }, ModelAction::Route { task_family: "x".to_string() }] {
            assert_eq!(action.clone(), action);
        }
    }

    #[test]
    fn every_model_action_variant_dispatches_through_run_with_dir_without_panicking() {
        let dir = scratch_dir("reach-every-variant");
        for action in [
            ModelAction::List,
            ModelAction::Show { model_id: "claude-fixture-flagship".to_string() },
            ModelAction::Route { task_family: "review".to_string() },
        ] {
            let _ = run_with_dir(&dir, false, &action);
        }
    }

    // ---- load_registry: direct unit tests -------------------------------------

    #[test]
    fn load_registry_over_a_directory_with_no_override_has_five_fixture_entries() {
        let dir = scratch_dir("load-registry-default");
        let registry = load_registry(&dir).expect("loads");
        assert_eq!(registry.entries().len(), 5);
    }

    #[test]
    fn load_registry_over_a_directory_that_does_not_exist_at_all_still_falls_back_to_fixture() {
        let dir = scratch_dir("load-registry-nonexistent-parent").join("does").join("not").join("exist");
        let registry = load_registry(&dir).expect("falls back to fixture, not an error");
        assert_eq!(registry.entries().len(), 5);
    }

    #[test]
    fn load_registry_with_a_new_model_override_adds_a_sixth_entry() {
        let dir = scratch_dir("load-registry-add");
        write_override(&dir, CUSTOM_OVERRIDE);
        let registry = load_registry(&dir).expect("loads");
        assert_eq!(registry.entries().len(), 6);
        assert!(registry.find("custom-fixture-model").is_some());
    }

    #[test]
    fn load_registry_override_replacing_an_existing_model_keeps_the_count_at_five() {
        let dir = scratch_dir("load-registry-replace");
        let text = r#"
            [[model]]
            model_id = "claude-fixture-flagship"
            family = "anthropic"
            benchmark_ts = "2026-12-25T00:00:00Z"

            [model.scores]
            rust-edit = 0.10
        "#;
        write_override(&dir, text);
        let registry = load_registry(&dir).expect("loads");
        assert_eq!(registry.entries().len(), 5);
        let entry = registry.find("claude-fixture-flagship").expect("still present");
        assert_eq!(entry.benchmark_ts(), "2026-12-25T00:00:00Z");
    }

    #[test]
    fn load_registry_propagates_a_real_io_error_that_is_not_not_found() {
        // Pointing the override path at a DIRECTORY (not a file) produces a
        // real IO error distinct from "not found" -- load_registry must
        // surface it as an Err, not silently fall back to the fixture.
        let dir = scratch_dir("load-registry-is-a-directory");
        let router_dir = dir.join(".lattice").join("router");
        fs::create_dir_all(router_dir.join("registry.toml")).expect("make registry.toml a directory, not a file");
        let result = load_registry(&dir);
        assert!(result.is_err(), "reading a directory as the override file must be a real error");
    }

    #[test]
    fn load_registry_error_message_names_the_override_path() {
        let dir = scratch_dir("load-registry-error-message");
        write_override(&dir, "not [ valid toml");
        let err = load_registry(&dir).expect_err("must fail");
        assert!(err.contains("registry.toml"));
    }

    // ---- model_entry_json: direct unit tests ----------------------------------

    #[test]
    fn model_entry_json_contains_the_model_id_field() {
        let mut scores = std::collections::BTreeMap::new();
        scores.insert(TaskFamily::RustEdit, ll_router::registry::CapabilityScore::new(0.75).expect("valid"));
        let entry = ModelEntry::new("json-check-model", ProviderFamily::OpenAi, scores, "2026-01-01T00:00:00Z").expect("valid");
        let value = model_entry_json(&entry);
        assert_eq!(value["model_id"], "json-check-model");
    }

    #[test]
    fn model_entry_json_contains_the_family_field() {
        let entry = ModelEntry::new("m", ProviderFamily::Xai, std::collections::BTreeMap::new(), "2026-01-01T00:00:00Z").expect("valid");
        let value = model_entry_json(&entry);
        assert_eq!(value["family"], "xai");
    }

    #[test]
    fn model_entry_json_contains_the_benchmark_ts_field() {
        let entry = ModelEntry::new("m", ProviderFamily::Local, std::collections::BTreeMap::new(), "2026-05-05T05:05:05Z").expect("valid");
        let value = model_entry_json(&entry);
        assert_eq!(value["benchmark_ts"], "2026-05-05T05:05:05Z");
    }

    #[test]
    fn model_entry_json_includes_every_scored_task_family() {
        let mut scores = std::collections::BTreeMap::new();
        scores.insert(TaskFamily::Architecture, ll_router::registry::CapabilityScore::new(0.5).expect("valid"));
        scores.insert(TaskFamily::Review, ll_router::registry::CapabilityScore::new(0.6).expect("valid"));
        let entry = ModelEntry::new("m", ProviderFamily::Google, scores, "2026-01-01T00:00:00Z").expect("valid");
        let value = model_entry_json(&entry);
        assert!(value["scores"]["architecture"].is_number());
        assert!(value["scores"]["review"].is_number());
    }

    #[test]
    fn model_entry_json_omits_unscored_task_families() {
        let mut scores = std::collections::BTreeMap::new();
        scores.insert(TaskFamily::Architecture, ll_router::registry::CapabilityScore::new(0.5).expect("valid"));
        let entry = ModelEntry::new("m", ProviderFamily::Google, scores, "2026-01-01T00:00:00Z").expect("valid");
        let value = model_entry_json(&entry);
        assert!(value["scores"].get("privacy-local").is_none());
    }

    #[test]
    fn model_entry_json_scores_are_numeric_values_not_strings() {
        let mut scores = std::collections::BTreeMap::new();
        scores.insert(TaskFamily::RustEdit, ll_router::registry::CapabilityScore::new(0.42).expect("valid"));
        let entry = ModelEntry::new("m", ProviderFamily::Local, scores, "2026-01-01T00:00:00Z").expect("valid");
        let value = model_entry_json(&entry);
        let score_value = value["scores"]["rust-edit"].as_f64().expect("numeric");
        assert!((score_value - 0.42).abs() < 1e-9);
    }

    // ---- fresh_receipt_id: direct unit tests ----------------------------------

    #[test]
    fn fresh_receipt_id_starts_with_the_expected_prefix() {
        let receipt_id = fresh_receipt_id("rust-edit", "2026-07-08T00:00:00Z").expect("valid");
        assert!(receipt_id.as_str().starts_with("cli-model-route-rust-edit-"));
    }

    #[test]
    fn fresh_receipt_id_sanitizes_an_odd_task_family_string() {
        let receipt_id = fresh_receipt_id("weird family!", "2026-07-08T00:00:00Z").expect("valid");
        assert!(receipt_id.as_str().contains("weird-family-"));
    }

    #[test]
    fn fresh_receipt_id_differs_across_distinct_timestamps() {
        let a = fresh_receipt_id("review", "2026-07-08T00:00:00Z").expect("valid");
        let b = fresh_receipt_id("review", "2026-07-08T00:00:01Z").expect("valid");
        assert_ne!(a, b);
    }

    #[test]
    fn fresh_receipt_id_is_the_same_for_the_same_family_and_timestamp() {
        let a = fresh_receipt_id("review", "2026-07-08T00:00:00Z").expect("valid");
        let b = fresh_receipt_id("review", "2026-07-08T00:00:00Z").expect("valid");
        assert_eq!(a, b);
    }

    // ---- show: additional edge cases ------------------------------------------

    #[test]
    fn show_json_fails_for_an_unknown_model_id() {
        let dir = scratch_dir("show-json-unknown");
        let code = run_with_dir(&dir, true, &ModelAction::Show { model_id: "ghost-model".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn show_over_a_directory_that_does_not_exist_at_all_still_finds_a_fixture_model() {
        let dir = scratch_dir("show-nonexistent-parent").join("does").join("not").join("exist");
        let code = run_with_dir(&dir, false, &ModelAction::Show { model_id: "claude-fixture-flagship".to_string() });
        assert_eq!(code_str(code), success());
    }

    // ---- route: additional edge cases -----------------------------------------

    #[test]
    fn route_over_a_directory_that_does_not_exist_at_all_still_routes() {
        let dir = scratch_dir("route-nonexistent-parent").join("does").join("not").join("exist");
        let code = run_with_dir(&dir, false, &ModelAction::Route { task_family: "review".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn list_over_a_directory_with_a_new_model_override_still_succeeds() {
        let dir = scratch_dir("list-new-model-override");
        write_override(&dir, CUSTOM_OVERRIDE);
        let registry = load_registry(&dir).expect("loads");
        assert_eq!(registry.entries().len(), 6);
        let code = run_with_dir(&dir, false, &ModelAction::List);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn route_over_registry_json_output_still_mints_a_receipt_for_a_refusal() {
        // A refusal must never SKIP receipt minting -- verified indirectly
        // here (a mint failure would surface as an "internal" FAILURE
        // eprintln branch distinct from the ordinary refusal FAILURE); both
        // exit FAILURE, but only the ordinary path is reachable for a
        // well-formed empty registry, which this asserts stays true.
        let registry = ModelRegistry::empty();
        let code = run_route_over_registry(&registry, true, "docs-graph");
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn registry_override_relative_path_constant_is_the_documented_location() {
        assert_eq!(super::REGISTRY_OVERRIDE_RELATIVE_PATH, ".lattice/router/registry.toml");
    }

    // ---- error next-action hints (T7.4) ----------------------------------------

    #[test]
    fn malformed_override_hint_is_non_empty_and_names_the_override_path() {
        assert!(!MALFORMED_OVERRIDE_HINT.is_empty());
        assert!(MALFORMED_OVERRIDE_HINT.contains("registry.toml"));
    }

    #[test]
    fn unknown_model_id_hint_names_the_list_verb_as_the_next_step() {
        assert!(!UNKNOWN_MODEL_ID_HINT.is_empty());
        assert!(UNKNOWN_MODEL_ID_HINT.contains("lattice model list"));
    }

    #[test]
    fn unknown_task_family_hint_enumerates_every_valid_family() {
        for family in ["architecture", "rust-edit", "review", "docs-graph", "shell-debug", "privacy-local"] {
            assert!(UNKNOWN_TASK_FAMILY_HINT.contains(family), "hint must mention {family}");
        }
    }

    #[test]
    fn every_model_hint_constant_is_distinct() {
        let hints = [MALFORMED_OVERRIDE_HINT, UNKNOWN_MODEL_ID_HINT, UNKNOWN_TASK_FAMILY_HINT];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }

    #[test]
    fn list_malformed_override_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice model list", "boom", MALFORMED_OVERRIDE_HINT);
        assert!(rendered.contains(MALFORMED_OVERRIDE_HINT));
        assert!(rendered.contains("(hint:"));
    }

    #[test]
    fn show_unknown_model_id_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice model show: unknown model_id 'x'", "no match", UNKNOWN_MODEL_ID_HINT);
        assert!(rendered.contains(UNKNOWN_MODEL_ID_HINT));
    }

    #[test]
    fn route_unknown_task_family_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice model route", "boom", UNKNOWN_TASK_FAMILY_HINT);
        assert!(rendered.contains(UNKNOWN_TASK_FAMILY_HINT));
    }
}
