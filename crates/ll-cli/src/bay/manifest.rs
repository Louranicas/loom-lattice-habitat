//! Bay manifest schema — `bays/<name>.toml` — grounded in
//! `../loom-lattice/specs/TAB_TOPOLOGY_AND_GLASS.md` §1 (bay anatomy) and
//! `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §5 (Taxonomy: Lattice → Bay →
//! Slot → Pane → Seat → Loom).
//!
//! Types here are schemars-derived so the shape can be exported as a JSON Schema artifact
//! (`schemas/bay-manifest.schema.json`, drift-tested by this module's test suite) without
//! depending on `ll-core`'s not-yet-landed typed IDs: `DESIGN_P0.md` §4 (cross-fiber contracts)
//! directs a P0 fiber that needs another fiber's not-yet-landed types to keep its own
//! module-local shape rather than adding a premature cross-crate dependency out of DAG order.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The maximum mutation class a bay's Glass/CLI surface may exercise — a fail-closed permission
/// bound (`TAB_TOPOLOGY_AND_GLASS.md` §1: "`permission_envelope` (read | `local_write` |
/// `process_control`)"). Shares its first three tokens with `fable.receipt.v1`'s
/// `permission_class` (`schemas/fable-receipt.schema.json`); a bay may declare only these three
/// non-armed classes statically — `external_write`/`armed`/`evolution_apply` are receipt-time,
/// not bay-declaration-time, concepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionEnvelope {
    /// Read-only: the bay's surface may observe lattice state but never mutate it.
    Read,
    /// Local writes only (e.g. repo edits, capsule curation) — no process control.
    LocalWrite,
    /// Full process control within the bay's own permission bound (dispatch, seat, arm).
    ProcessControl,
}

/// The three deterministic work-area slots every bay carries, in addition to the universal
/// `side` (Navigator) and `glass` (telemetry rail) slots that are not loom-seat-bindable —
/// `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §5 Taxonomy: "Slot (`side` · `left` ·
/// `topright` · `botright` · `glass`)". Loom seats bind only to these three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum WorkSlot {
    /// The operator/loom seat, ~50% of the bay (`TAB_TOPOLOGY_AND_GLASS.md` §1).
    #[serde(rename = "left")]
    Left,
    /// The monitor pane, top half of the right work column.
    #[serde(rename = "topright")]
    TopRight,
    /// The shell/test pane, bottom half of the right work column.
    #[serde(rename = "botright")]
    BotRight,
}

impl WorkSlot {
    /// Returns the corpus-canonical wire token for this slot (`left` / `topright` / `botright`).
    #[must_use]
    pub fn as_wire_str(self) -> &'static str {
        match self {
            WorkSlot::Left => "left",
            WorkSlot::TopRight => "topright",
            WorkSlot::BotRight => "botright",
        }
    }
}

/// One pre-declared loom-seat placeholder bound to a deterministic work-area slot. No live loom
/// is bound at genesis — the manifest only reserves the slot's name/purpose; `lattice loom seat`
/// performs the live runtime bind once `ll-loom` lands (P2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomSeat {
    /// Which of the three deterministic work-area slots this seat occupies.
    pub slot: WorkSlot,
    /// A short human-facing seat label (e.g. `"conductor"`, `"monitor"`, `"shell"`).
    pub name: String,
    /// One-line description of what this seat is for.
    pub purpose: String,
}

/// The bay's Glass rail declaration: the ordered module list rendered under the Universal Spine
/// (`TAB_TOPOLOGY_AND_GLASS.md` §4 "Glass module contract").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GlassSection {
    /// Ordered, duplicate-free `lower_snake_case` glass module ids this bay's rail renders.
    pub modules: Vec<String>,
}

/// A rung of the habitat comms ladder — `CLAUDE.md` "Comms by intent": `cc-pipe` (plugin-pipe,
/// µs-ms) · Atuin KV (durable) · PV2 UDS bus (high-rate) · `fleet-ctl` (~6s fallback);
/// `TAB_TOPOLOGY_AND_GLASS.md` §5 Bay 9 `channel_ladder`: "pipe → KV → UDS bus → fleet-ctl".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommsChannel {
    /// The Zellij plugin pipe — every Glass module's baseline daemon-push transport.
    Pipe,
    /// Atuin KV — durable, fleet-wide backbone state.
    Kv,
    /// The PV2 UDS bus — high-rate telemetry.
    UdsBus,
    /// `fleet-ctl` — the ~6s slow-path fallback.
    FleetCtl,
}

/// The bay's comms-ladder declaration: which rungs its daemon topics ride.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommsSection {
    /// Non-empty, duplicate-free set of comms-ladder rungs this bay uses.
    pub channels: Vec<CommsChannel>,
}

/// A single bay manifest — `bays/<name>.toml` — `TAB_TOPOLOGY_AND_GLASS.md` §1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BayManifest {
    /// Bay identifier; MUST equal the manifest file's stem (`bays/<id>.toml`).
    pub id: String,
    /// One-line statement of what the bay is for.
    pub purpose: String,
    /// The fail-closed permission bound for this bay's surface.
    pub permission_envelope: PermissionEnvelope,
    /// The three deterministic work-area seat declarations (left/topright/botright).
    pub looms: Vec<LoomSeat>,
    /// The Glass rail module declaration.
    pub glass: GlassSection,
    /// The comms-ladder declaration.
    pub comms: CommsSection,
    /// Optional KDL layout fragment reference (`layouts/bays/<id>.kdl`). Layout fragments land
    /// at P1 (T1.5 `gold-11.kdl` bring-up), so this is `None` for every P0 gold bay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<String>,
    /// Per-bay standing-alarm budget (ISA-18.2 alert-flooding guidance recommends `<= 6`).
    pub alarm_budget: u32,
}

#[cfg(test)]
mod tests {
    use super::{
        BayManifest, CommsChannel, CommsSection, GlassSection, LoomSeat, PermissionEnvelope,
        WorkSlot,
    };

    fn sample_manifest(layout: Option<&str>) -> BayManifest {
        BayManifest {
            id: "orchestrator".to_owned(),
            purpose: "Lattice-wide command seat.".to_owned(),
            permission_envelope: PermissionEnvelope::ProcessControl,
            looms: vec![
                LoomSeat {
                    slot: WorkSlot::Left,
                    name: "conductor".to_owned(),
                    purpose: "Primary operator seat.".to_owned(),
                },
                LoomSeat {
                    slot: WorkSlot::TopRight,
                    name: "monitor".to_owned(),
                    purpose: "Fleet-vitals monitor.".to_owned(),
                },
                LoomSeat {
                    slot: WorkSlot::BotRight,
                    name: "shell".to_owned(),
                    purpose: "Ad-hoc shell.".to_owned(),
                },
            ],
            glass: GlassSection {
                modules: vec!["fleet_vitals".to_owned(), "dispatch_queue".to_owned()],
            },
            comms: CommsSection {
                channels: vec![CommsChannel::Pipe, CommsChannel::Kv],
            },
            layout: layout.map(ToOwned::to_owned),
            alarm_budget: 6,
        }
    }

    #[test]
    fn permission_envelope_read_serializes_to_read() {
        let json = serde_json::to_string(&PermissionEnvelope::Read).unwrap();
        assert_eq!(json, "\"read\"");
    }

    #[test]
    fn permission_envelope_local_write_serializes_to_local_write() {
        let json = serde_json::to_string(&PermissionEnvelope::LocalWrite).unwrap();
        assert_eq!(json, "\"local_write\"");
    }

    #[test]
    fn permission_envelope_process_control_serializes_to_process_control() {
        let json = serde_json::to_string(&PermissionEnvelope::ProcessControl).unwrap();
        assert_eq!(json, "\"process_control\"");
    }

    #[test]
    fn permission_envelope_read_roundtrips() {
        let back: PermissionEnvelope = serde_json::from_str("\"read\"").unwrap();
        assert_eq!(back, PermissionEnvelope::Read);
    }

    #[test]
    fn permission_envelope_local_write_roundtrips() {
        let back: PermissionEnvelope = serde_json::from_str("\"local_write\"").unwrap();
        assert_eq!(back, PermissionEnvelope::LocalWrite);
    }

    #[test]
    fn permission_envelope_process_control_roundtrips() {
        let back: PermissionEnvelope = serde_json::from_str("\"process_control\"").unwrap();
        assert_eq!(back, PermissionEnvelope::ProcessControl);
    }

    #[test]
    fn permission_envelope_rejects_unknown_token() {
        let result: Result<PermissionEnvelope, _> = serde_json::from_str("\"external_write\"");
        assert!(result.is_err());
    }

    #[test]
    fn work_slot_left_wire_token() {
        assert_eq!(WorkSlot::Left.as_wire_str(), "left");
    }

    #[test]
    fn work_slot_topright_wire_token() {
        assert_eq!(WorkSlot::TopRight.as_wire_str(), "topright");
    }

    #[test]
    fn work_slot_botright_wire_token() {
        assert_eq!(WorkSlot::BotRight.as_wire_str(), "botright");
    }

    #[test]
    fn work_slot_serde_left_roundtrips() {
        let json = serde_json::to_string(&WorkSlot::Left).unwrap();
        assert_eq!(json, "\"left\"");
        let back: WorkSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, WorkSlot::Left);
    }

    #[test]
    fn work_slot_serde_topright_roundtrips() {
        let json = serde_json::to_string(&WorkSlot::TopRight).unwrap();
        assert_eq!(json, "\"topright\"");
        let back: WorkSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, WorkSlot::TopRight);
    }

    #[test]
    fn work_slot_serde_botright_roundtrips() {
        let json = serde_json::to_string(&WorkSlot::BotRight).unwrap();
        assert_eq!(json, "\"botright\"");
        let back: WorkSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, WorkSlot::BotRight);
    }

    #[test]
    fn work_slot_rejects_unknown_token() {
        let result: Result<WorkSlot, _> = serde_json::from_str("\"side\"");
        assert!(result.is_err());
    }

    #[test]
    fn comms_channel_pipe_serializes_to_pipe() {
        assert_eq!(serde_json::to_string(&CommsChannel::Pipe).unwrap(), "\"pipe\"");
    }

    #[test]
    fn comms_channel_kv_serializes_to_kv() {
        assert_eq!(serde_json::to_string(&CommsChannel::Kv).unwrap(), "\"kv\"");
    }

    #[test]
    fn comms_channel_uds_bus_serializes_to_uds_bus() {
        assert_eq!(
            serde_json::to_string(&CommsChannel::UdsBus).unwrap(),
            "\"uds_bus\""
        );
    }

    #[test]
    fn comms_channel_fleet_ctl_serializes_to_fleet_ctl() {
        assert_eq!(
            serde_json::to_string(&CommsChannel::FleetCtl).unwrap(),
            "\"fleet_ctl\""
        );
    }

    #[test]
    fn comms_channel_roundtrip_all_variants() {
        for channel in [
            CommsChannel::Pipe,
            CommsChannel::Kv,
            CommsChannel::UdsBus,
            CommsChannel::FleetCtl,
        ] {
            let json = serde_json::to_string(&channel).unwrap();
            let back: CommsChannel = serde_json::from_str(&json).unwrap();
            assert_eq!(back, channel);
        }
    }

    #[test]
    fn comms_channel_rejects_unknown_token() {
        let result: Result<CommsChannel, _> = serde_json::from_str("\"fleet-ctl\"");
        assert!(result.is_err());
    }

    #[test]
    fn loom_seat_roundtrips_through_toml() {
        let seat = LoomSeat {
            slot: WorkSlot::Left,
            name: "conductor".to_owned(),
            purpose: "Primary seat.".to_owned(),
        };
        let text = toml::to_string(&seat).unwrap();
        let back: LoomSeat = toml::from_str(&text).unwrap();
        assert_eq!(back, seat);
    }

    #[test]
    fn glass_section_roundtrips_through_toml() {
        let glass = GlassSection {
            modules: vec!["fleet_vitals".to_owned(), "dispatch_queue".to_owned()],
        };
        let text = toml::to_string(&glass).unwrap();
        let back: GlassSection = toml::from_str(&text).unwrap();
        assert_eq!(back, glass);
    }

    #[test]
    fn comms_section_roundtrips_through_toml() {
        let comms = CommsSection {
            channels: vec![CommsChannel::Pipe, CommsChannel::UdsBus],
        };
        let text = toml::to_string(&comms).unwrap();
        let back: CommsSection = toml::from_str(&text).unwrap();
        assert_eq!(back, comms);
    }

    #[test]
    fn bay_manifest_full_roundtrip_with_layout() {
        let manifest = sample_manifest(Some("layouts/bays/orchestrator.kdl"));
        let text = toml::to_string(&manifest).unwrap();
        let back: BayManifest = toml::from_str(&text).unwrap();
        assert_eq!(back, manifest);
    }

    #[test]
    fn bay_manifest_full_roundtrip_without_layout() {
        let manifest = sample_manifest(None);
        let text = toml::to_string(&manifest).unwrap();
        assert!(!text.contains("layout"));
        let back: BayManifest = toml::from_str(&text).unwrap();
        assert_eq!(back, manifest);
    }

    #[test]
    fn bay_manifest_missing_required_field_fails_to_parse() {
        let text = r#"
            id = "orchestrator"
            purpose = "x"
            permission_envelope = "read"
            looms = []
            [glass]
            modules = []
            [comms]
            channels = []
        "#;
        let result: Result<BayManifest, _> = toml::from_str(text);
        assert!(result.is_err(), "missing alarm_budget must fail to parse");
    }

    #[test]
    fn bay_manifest_layout_field_is_skipped_when_none_on_serialize() {
        let manifest = sample_manifest(None);
        let json = serde_json::to_value(&manifest).unwrap();
        assert!(json.get("layout").is_none());
    }

    #[test]
    fn bay_manifest_layout_field_is_present_when_some_on_serialize() {
        let manifest = sample_manifest(Some("layouts/bays/orchestrator.kdl"));
        let json = serde_json::to_value(&manifest).unwrap();
        assert_eq!(
            json.get("layout").and_then(serde_json::Value::as_str),
            Some("layouts/bays/orchestrator.kdl")
        );
    }

    #[test]
    fn bay_manifest_schema_contains_expected_top_level_properties() {
        let schema = schemars::schema_for!(BayManifest);
        let value = schema.as_value();
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .unwrap();
        for key in [
            "id",
            "purpose",
            "permission_envelope",
            "looms",
            "glass",
            "comms",
            "alarm_budget",
        ] {
            assert!(properties.contains_key(key), "schema missing property `{key}`");
        }
    }

    #[test]
    fn bay_manifest_schema_permission_envelope_enum_values_present() {
        let schema = schemars::schema_for!(BayManifest);
        let text = serde_json::to_string(schema.as_value()).unwrap();
        for token in ["\"read\"", "\"local_write\"", "\"process_control\""] {
            assert!(text.contains(token), "schema missing enum token {token}");
        }
    }

    #[test]
    fn bay_manifest_schema_artifact_matches_vendored_file() {
        let schema = schemars::schema_for!(BayManifest);
        let generated =
            serde_json::to_string_pretty(schema.as_value()).unwrap();
        let artifact_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/bay-manifest.schema.json");

        if std::env::var_os("LL_REGEN_BAY_SCHEMA").is_some() {
            std::fs::write(&artifact_path, format!("{generated}\n"))
                .unwrap_or_else(|e| panic!("regen write to {}: {e}", artifact_path.display()));
            return;
        }

        let on_disk = std::fs::read_to_string(&artifact_path).unwrap_or_else(|e| {
            panic!(
                "failed reading {}: {e} (run `LL_REGEN_BAY_SCHEMA=1 cargo test -p ll-cli \
                 bay_manifest_schema_artifact` to (re)generate)",
                artifact_path.display()
            )
        });
        assert_eq!(
            on_disk.trim_end(),
            generated.trim_end(),
            "schemas/bay-manifest.schema.json is stale — regen with LL_REGEN_BAY_SCHEMA=1"
        );
    }
}
