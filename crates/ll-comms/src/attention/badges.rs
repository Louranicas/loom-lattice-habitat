//! The tab-bar badge feed model (T3.3).
//!
//! [`badge_feed`] derives one [`BadgeRow`] per bay that currently has at
//! least one **pending** attention row (`!`[`super::ledger::AttentionRow::derived_done`]):
//! a done row contributes neither to a bay's badge `count` nor its
//! `top_priority` — a badge exists to tell the operator "this bay still
//! needs you", and a self-resolved (idle + unseen) row does not. Bays with
//! zero pending rows are simply omitted (no zero-count badge is ever
//! emitted).
//!
//! This is the payload the reserved `lattice://fleet/badges` daemon topic
//! will carry once the daemon un-reserves it (a deferred live-lane
//! follow-up — NOT built by this fiber, see `DESIGN_P3.md` risks).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ledger::AttentionLedger;
use super::priority::Priority;
use super::rollup::rollup;

/// One tab-bar badge feed row: how many pending-attention items a bay has,
/// and the highest [`Priority`] among them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BadgeRow {
    /// The bay this badge is for.
    pub bay_id: String,
    /// Number of pending-attention rows in this bay (rows for which
    /// [`super::ledger::AttentionRow::derived_done`] is `false`).
    pub count: usize,
    /// The highest [`Priority`] among this bay's pending-attention rows
    /// (via [`rollup`]).
    pub top_priority: Priority,
}

/// Derives the tab-bar badge feed from `ledger`: one [`BadgeRow`] per bay
/// with at least one pending-attention row, in first-seen bay order. A bay
/// with zero pending rows (every row [`super::ledger::AttentionRow::derived_done`]),
/// or no rows at all, is omitted entirely.
#[must_use]
pub fn badge_feed(ledger: &AttentionLedger) -> Vec<BadgeRow> {
    let mut bay_ids: Vec<&str> = Vec::new();
    for row in ledger.rows() {
        if !bay_ids.contains(&row.bay_id.as_str()) {
            bay_ids.push(row.bay_id.as_str());
        }
    }
    bay_ids
        .into_iter()
        .filter_map(|bay_id| {
            let pending: Vec<Priority> = ledger
                .by_bay(bay_id)
                .into_iter()
                .filter(|row| !row.derived_done())
                .map(|row| row.priority)
                .collect();
            if pending.is_empty() {
                None
            } else {
                Some(BadgeRow {
                    bay_id: bay_id.to_string(),
                    count: pending.len(),
                    top_priority: rollup(&pending),
                })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{badge_feed, BadgeRow};
    use crate::attention::ledger::{AttentionLedger, AttentionRow};
    use crate::attention::priority::Priority;

    #[test]
    fn badge_feed_of_empty_ledger_is_empty() {
        let ledger = AttentionLedger::new();
        assert!(badge_feed(&ledger).is_empty());
    }

    #[test]
    fn badge_feed_omits_bay_where_every_row_is_done() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Alarm, false, true));
        assert!(badge_feed(&ledger).is_empty());
    }

    #[test]
    fn badge_feed_includes_bay_with_one_pending_row() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed.len(), 1);
        assert_eq!(feed[0].bay_id, "b1");
        assert_eq!(feed[0].count, 1);
        assert_eq!(feed[0].top_priority, Priority::Warn);
    }

    #[test]
    fn badge_feed_count_only_counts_pending_rows_not_total_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, true)); // done
        ledger.insert(AttentionRow::new("p3", "b1", Priority::Info, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed[0].count, 2);
    }

    #[test]
    fn badge_feed_top_priority_ignores_done_rows_priority() {
        // The done row carries Alarm, but it must not influence top_priority
        // since it no longer needs attention.
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("done", "b1", Priority::Alarm, false, true));
        ledger.insert(AttentionRow::new("pending", "b1", Priority::Notice, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed[0].top_priority, Priority::Notice);
    }

    #[test]
    fn badge_feed_top_priority_is_max_of_pending_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Alarm, false, false));
        ledger.insert(AttentionRow::new("p3", "b1", Priority::Notice, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed[0].top_priority, Priority::Alarm);
    }

    #[test]
    fn badge_feed_emits_one_row_per_bay_in_first_seen_order() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b2", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        let feed = badge_feed(&ledger);
        let bay_ids: Vec<&str> = feed.iter().map(|b| b.bay_id.as_str()).collect();
        assert_eq!(bay_ids, vec!["b2", "b1"]);
    }

    #[test]
    fn badge_feed_handles_multiple_bays_independently() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Alarm, false, false));
        ledger.insert(AttentionRow::new("p3", "b2", Priority::Info, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed.len(), 2);
        let b1 = feed.iter().find(|b| b.bay_id == "b1").expect("b1 present");
        assert_eq!(b1.count, 1);
        assert_eq!(b1.top_priority, Priority::Warn);
        let b2 = feed.iter().find(|b| b.bay_id == "b2").expect("b2 present");
        assert_eq!(b2.count, 2);
        assert_eq!(b2.top_priority, Priority::Alarm);
    }

    #[test]
    fn badge_row_json_roundtrips() {
        let row = BadgeRow {
            bay_id: "b1".to_string(),
            count: 3,
            top_priority: Priority::Warn,
        };
        let json = serde_json::to_string(&row).expect("serialize");
        let back: BadgeRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, row);
    }

    #[test]
    fn badge_row_json_uses_expected_field_names() {
        let row = BadgeRow {
            bay_id: "b1".to_string(),
            count: 1,
            top_priority: Priority::Info,
        };
        let value = serde_json::to_value(&row).expect("serialize");
        let object = value.as_object().expect("object");
        for key in ["bay_id", "count", "top_priority"] {
            assert!(object.contains_key(key), "missing key '{key}'");
        }
    }

    #[test]
    fn badge_feed_single_pending_alarm_row_reports_alarm() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "only-bay", Priority::Alarm, false, false));
        let feed = badge_feed(&ledger);
        assert_eq!(feed.len(), 1);
        assert_eq!(feed[0].top_priority, Priority::Alarm);
        assert_eq!(feed[0].count, 1);
    }
}
