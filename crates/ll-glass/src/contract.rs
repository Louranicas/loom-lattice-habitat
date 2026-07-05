//! `module.toml` contract loader — the mandatory ISA-18.2 alarm table every
//! glass module MUST declare (`DESIGN_P1.md` T1.2 row).
//!
//! A [`ModuleContract`] is parsed once (pure, from a `&str` — this crate
//! never reads a file itself; the daemon or a build script owns that IO)
//! and then consulted by the render kit ([`crate::renderkit::budget`]) to
//! reject any alarm id that was not declared. The alarm table is mandatory:
//! a `module.toml` with an empty `[[alarm]]` array fails to parse into a
//! [`ModuleContract`] at all.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// ISA-18.2 (ANSI/ISA-18.2-2016 §5.3) alarm priority classes, ordered from
/// least to most severe so [`Ord`] gives the correct "most severe first"
/// ranking when reversed.
///
/// `Journal` is the ISA-18.2 "diagnostic, non-actionable" class: it is
/// still a registered alarm (so it can appear in the mandatory table) but
/// never contributes to the spine's attention rollup as an actionable item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmPriority {
    /// Informational / diagnostic; non-actionable.
    Journal,
    /// Low-priority attention; no immediate action required.
    Low,
    /// Medium-priority attention; caution.
    Medium,
    /// High-priority attention; action expected soon.
    High,
    /// Critical; immediate action expected.
    Critical,
}

impl AlarmPriority {
    /// Returns the canonical lowercase wire string for this priority.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Journal => "journal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses an [`AlarmPriority`] from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::UnknownPriority`] if `s` is not one of
    /// `journal`, `low`, `medium`, `high`, `critical`.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        match s {
            "journal" => Ok(Self::Journal),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(ContractError::UnknownPriority(other.to_string())),
        }
    }

    /// Returns `true` for the two priorities ISA-18.2 treats as demanding
    /// operator action (`High`, `Critical`).
    #[must_use]
    pub fn is_actionable(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

impl std::fmt::Display for AlarmPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of a module's ISA-18.2 alarm table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmDef {
    /// The alarm's stable id, unique within its module (e.g. `"svc_down"`).
    pub id: String,
    /// The alarm's ISA-18.2 priority class.
    pub priority: AlarmPriority,
    /// The alarm's canonical human-readable message.
    pub message: String,
}

/// The raw `module.toml` shape, deserialized directly by `toml` before
/// [`ModuleContract::from_raw`] applies the mandatory-table + charset
/// validation law.
#[derive(Debug, Deserialize)]
struct RawModuleContract {
    id: String,
    title: String,
    topic: String,
    #[serde(default)]
    alarm: Vec<AlarmDef>,
}

/// A validated glass-module contract: identity, its `lattice://` topic, and
/// its mandatory ISA-18.2 alarm table.
///
/// Construct via [`ModuleContract::from_toml_str`] (parses `module.toml`
/// text) or [`ModuleContract::new`] (build programmatically, e.g. from a
/// fixture harness). Both paths run the same validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleContract {
    id: String,
    title: String,
    topic: String,
    alarms: BTreeMap<String, AlarmDef>,
}

/// Errors returned while loading or validating a [`ModuleContract`].
#[derive(Debug, Error)]
pub enum ContractError {
    /// The `module.toml` text failed to parse as TOML at all.
    #[error("module.toml failed to parse: {0}")]
    Parse(#[from] Box<toml::de::Error>),
    /// A required text field (`id`, `title`, or `topic`) was empty or
    /// whitespace-only.
    #[error("module.toml field `{0}` must not be empty")]
    EmptyField(&'static str),
    /// `topic` did not start with the `lattice://` scheme (§1 registry
    /// law).
    #[error("module.toml `topic` must start with `lattice://`, got `{0}`")]
    InvalidTopic(String),
    /// The mandatory ISA-18.2 `[[alarm]]` table was empty. Every glass
    /// module MUST declare at least one alarm.
    #[error(
        "module.toml's ISA-18.2 alarm table (`[[alarm]]`) is empty — every \
         glass module must declare at least one alarm"
    )]
    MissingAlarmTable,
    /// An `[[alarm]]` entry's `id` or `message` field was empty.
    #[error("module.toml alarm entry field `{0}` must not be empty")]
    EmptyAlarmField(&'static str),
    /// Two `[[alarm]]` entries declared the same `id`.
    #[error("module.toml declares duplicate alarm id `{0}`")]
    DuplicateAlarmId(String),
    /// [`AlarmPriority::parse`] was given a string outside the five
    /// canonical ISA-18.2 priority names.
    #[error("unknown alarm priority `{0}` (expected critical|high|medium|low|journal)")]
    UnknownPriority(String),
}

impl ModuleContract {
    /// Parses and validates a `module.toml` document from its text.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Parse`] on malformed TOML, or any of the
    /// validation variants (`EmptyField`, `InvalidTopic`,
    /// `MissingAlarmTable`, `EmptyAlarmField`, `DuplicateAlarmId`) if the
    /// parsed document violates the contract's mandatory shape.
    pub fn from_toml_str(input: &str) -> Result<Self, ContractError> {
        let raw: RawModuleContract =
            toml::from_str(input).map_err(|err| ContractError::Parse(Box::new(err)))?;
        Self::from_raw(raw)
    }

    /// Builds and validates a [`ModuleContract`] programmatically (e.g. from
    /// a fixture harness), running the exact same checks
    /// [`ModuleContract::from_toml_str`] runs.
    ///
    /// # Errors
    ///
    /// See [`ModuleContract::from_toml_str`] for the validation variants
    /// this can return (parse errors excepted — there is no TOML text
    /// here).
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        topic: impl Into<String>,
        alarms: Vec<AlarmDef>,
    ) -> Result<Self, ContractError> {
        Self::from_raw(RawModuleContract {
            id: id.into(),
            title: title.into(),
            topic: topic.into(),
            alarm: alarms,
        })
    }

    fn from_raw(raw: RawModuleContract) -> Result<Self, ContractError> {
        if raw.id.trim().is_empty() {
            return Err(ContractError::EmptyField("id"));
        }
        if raw.title.trim().is_empty() {
            return Err(ContractError::EmptyField("title"));
        }
        if raw.topic.trim().is_empty() {
            return Err(ContractError::EmptyField("topic"));
        }
        if !raw.topic.starts_with("lattice://") {
            return Err(ContractError::InvalidTopic(raw.topic));
        }
        if raw.alarm.is_empty() {
            return Err(ContractError::MissingAlarmTable);
        }

        let mut alarms = BTreeMap::new();
        for def in raw.alarm {
            if def.id.trim().is_empty() {
                return Err(ContractError::EmptyAlarmField("id"));
            }
            if def.message.trim().is_empty() {
                return Err(ContractError::EmptyAlarmField("message"));
            }
            let id = def.id.clone();
            if alarms.insert(id.clone(), def).is_some() {
                return Err(ContractError::DuplicateAlarmId(id));
            }
        }

        Ok(Self {
            id: raw.id,
            title: raw.title,
            topic: raw.topic,
            alarms,
        })
    }

    /// Returns the module's stable id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the module's display title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the module's sole subscribed `lattice://` topic.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Looks up an alarm definition by id.
    #[must_use]
    pub fn alarm(&self, id: &str) -> Option<&AlarmDef> {
        self.alarms.get(id)
    }

    /// Returns `true` if `id` is a registered alarm in this contract's
    /// ISA-18.2 table.
    #[must_use]
    pub fn is_registered(&self, id: &str) -> bool {
        self.alarms.contains_key(id)
    }

    /// Returns the number of alarms registered in this contract.
    #[must_use]
    pub fn alarm_count(&self) -> usize {
        self.alarms.len()
    }

    /// Iterates the registered alarm ids in ascending lexicographic order.
    pub fn alarm_ids(&self) -> impl Iterator<Item = &str> {
        self.alarms.keys().map(String::as_str)
    }

    /// Iterates the registered alarm definitions in ascending id order.
    pub fn alarms(&self) -> impl Iterator<Item = &AlarmDef> {
        self.alarms.values()
    }
}

#[cfg(test)]
mod tests {
    use super::{AlarmDef, AlarmPriority, ContractError, ModuleContract};

    const MINIMAL: &str = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "high"
message = "something happened"
"#;

    #[test]
    fn parses_a_minimal_valid_contract() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        assert_eq!(contract.id(), "m1");
        assert_eq!(contract.title(), "Module One");
        assert_eq!(contract.topic(), "lattice://m1");
        assert_eq!(contract.alarm_count(), 1);
    }

    #[test]
    fn registered_alarm_is_found_with_correct_fields() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        let def = contract.alarm("a1").expect("must be registered");
        assert_eq!(def.priority, AlarmPriority::High);
        assert_eq!(def.message, "something happened");
    }

    #[test]
    fn is_registered_true_for_known_id() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        assert!(contract.is_registered("a1"));
    }

    #[test]
    fn is_registered_false_for_unknown_id() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        assert!(!contract.is_registered("nope"));
    }

    #[test]
    fn alarm_lookup_returns_none_for_unknown_id() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        assert!(contract.alarm("nope").is_none());
    }

    #[test]
    fn rejects_empty_alarm_table_mandatory_law() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::MissingAlarmTable));
    }

    #[test]
    fn rejects_explicit_empty_alarm_array() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"
alarm = []
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::MissingAlarmTable));
    }

    #[test]
    fn rejects_malformed_toml() {
        let err = ModuleContract::from_toml_str("this is not [ toml").expect_err("must fail");
        assert!(matches!(err, ContractError::Parse(_)));
    }

    #[test]
    fn rejects_empty_id_field() {
        let toml = r#"
id = ""
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "low"
message = "m"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::EmptyField("id")));
    }

    #[test]
    fn rejects_whitespace_only_title() {
        let toml = r#"
id = "m1"
title = "   "
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "low"
message = "m"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::EmptyField("title")));
    }

    #[test]
    fn rejects_topic_missing_scheme() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "m1"

[[alarm]]
id = "a1"
priority = "low"
message = "m"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidTopic(t) if t == "m1"));
    }

    #[test]
    fn rejects_duplicate_alarm_ids() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "low"
message = "first"

[[alarm]]
id = "a1"
priority = "high"
message = "second"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::DuplicateAlarmId(id) if id == "a1"));
    }

    #[test]
    fn rejects_empty_alarm_id() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = ""
priority = "low"
message = "m"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::EmptyAlarmField("id")));
    }

    #[test]
    fn rejects_empty_alarm_message() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "low"
message = ""
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::EmptyAlarmField("message")));
    }

    #[test]
    fn rejects_unknown_priority_string() {
        let toml = r#"
id = "m1"
title = "Module One"
topic = "lattice://m1"

[[alarm]]
id = "a1"
priority = "urgent"
message = "m"
"#;
        let err = ModuleContract::from_toml_str(toml).expect_err("must fail");
        assert!(matches!(err, ContractError::Parse(_)));
    }

    #[test]
    fn new_builds_a_contract_programmatically() {
        let contract = ModuleContract::new(
            "prog",
            "Programmatic",
            "lattice://prog",
            vec![AlarmDef {
                id: "x".to_string(),
                priority: AlarmPriority::Critical,
                message: "boom".to_string(),
            }],
        )
        .expect("valid");
        assert_eq!(contract.id(), "prog");
        assert!(contract.is_registered("x"));
    }

    #[test]
    fn new_rejects_empty_alarms_too() {
        let err = ModuleContract::new("prog", "Programmatic", "lattice://prog", vec![])
            .expect_err("must fail");
        assert!(matches!(err, ContractError::MissingAlarmTable));
    }

    #[test]
    fn alarm_ids_are_sorted_ascending() {
        let contract = ModuleContract::new(
            "prog",
            "Programmatic",
            "lattice://prog",
            vec![
                AlarmDef {
                    id: "zeta".to_string(),
                    priority: AlarmPriority::Low,
                    message: "z".to_string(),
                },
                AlarmDef {
                    id: "alpha".to_string(),
                    priority: AlarmPriority::Low,
                    message: "a".to_string(),
                },
            ],
        )
        .expect("valid");
        let ids: Vec<&str> = contract.alarm_ids().collect();
        assert_eq!(ids, vec!["alpha", "zeta"]);
    }

    #[test]
    fn alarms_iterator_yields_all_defs() {
        let contract = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        let defs: Vec<&AlarmDef> = contract.alarms().collect();
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].id, "a1");
    }

    #[test]
    fn priority_ordering_places_critical_highest() {
        assert!(AlarmPriority::Critical > AlarmPriority::High);
        assert!(AlarmPriority::High > AlarmPriority::Medium);
        assert!(AlarmPriority::Medium > AlarmPriority::Low);
        assert!(AlarmPriority::Low > AlarmPriority::Journal);
    }

    #[test]
    fn priority_as_str_round_trips_through_parse() {
        for p in [
            AlarmPriority::Journal,
            AlarmPriority::Low,
            AlarmPriority::Medium,
            AlarmPriority::High,
            AlarmPriority::Critical,
        ] {
            let parsed = AlarmPriority::parse(p.as_str()).expect("valid");
            assert_eq!(parsed, p);
        }
    }

    #[test]
    fn priority_parse_rejects_unknown_string() {
        let err = AlarmPriority::parse("nonsense").expect_err("must fail");
        assert!(matches!(err, ContractError::UnknownPriority(s) if s == "nonsense"));
    }

    #[test]
    fn priority_is_actionable_only_for_high_and_critical() {
        assert!(!AlarmPriority::Journal.is_actionable());
        assert!(!AlarmPriority::Low.is_actionable());
        assert!(!AlarmPriority::Medium.is_actionable());
        assert!(AlarmPriority::High.is_actionable());
        assert!(AlarmPriority::Critical.is_actionable());
    }

    #[test]
    fn priority_display_matches_as_str() {
        assert_eq!(AlarmPriority::Medium.to_string(), "medium");
    }

    #[test]
    fn contract_equality_is_structural() {
        let a = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        let b = ModuleContract::from_toml_str(MINIMAL).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn contract_with_multiple_alarms_across_all_priorities() {
        let toml = r#"
id = "m2"
title = "Module Two"
topic = "lattice://m2"

[[alarm]]
id = "c"
priority = "critical"
message = "c"

[[alarm]]
id = "h"
priority = "high"
message = "h"

[[alarm]]
id = "m"
priority = "medium"
message = "m"

[[alarm]]
id = "l"
priority = "low"
message = "l"

[[alarm]]
id = "j"
priority = "journal"
message = "j"
"#;
        let contract = ModuleContract::from_toml_str(toml).expect("valid");
        assert_eq!(contract.alarm_count(), 5);
        for id in ["c", "h", "m", "l", "j"] {
            assert!(contract.is_registered(id));
        }
    }

    #[test]
    fn topic_accepts_a_feed_suffixed_lattice_uri() {
        let toml = r#"
id = "m3"
title = "Module Three"
topic = "lattice://command/fleet_vitals"

[[alarm]]
id = "a"
priority = "low"
message = "m"
"#;
        let contract = ModuleContract::from_toml_str(toml).expect("valid");
        assert_eq!(contract.topic(), "lattice://command/fleet_vitals");
    }
}
