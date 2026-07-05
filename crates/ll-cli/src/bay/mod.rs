//! Bay manifests — schema + directory/file validators.
//!
//! Fiber ownership: F6 (`DESIGN_P0.md` §4, T0.5). Grounded in
//! `../loom-lattice/specs/TAB_TOPOLOGY_AND_GLASS.md` (bay anatomy, Glass module contract, the
//! 11 gold bays) and `../loom-lattice/CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §5/§8
//! (Taxonomy, `lattice bay validate [--all]` CLI surface).

pub mod manifest;
pub mod validate;

pub use manifest::{
    BayManifest, CommsChannel, CommsSection, GlassSection, LoomSeat, PermissionEnvelope, WorkSlot,
};
pub use validate::{
    is_kdl_extension, is_lower_snake_case, load_bay_manifest, validate_bay_file, validate_dir,
    validate_manifest, BayFileError, BayFileReport, BayValidationFailure, DirError, DirReport,
    ValidationError, MAX_ALARM_BUDGET, MAX_GLASS_MODULES, MIN_ALARM_BUDGET,
    RECOMMENDED_ALARM_BUDGET, REQUIRED_SEAT_COUNT,
};
