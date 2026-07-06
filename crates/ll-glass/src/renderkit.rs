//! Render kit: pure `state -> frame` rendering primitives shared by every
//! glass module (bay glasses [T1.4], `glass-spine` [T1.3], and the
//! fleeting chattering-alarm counter [T1.8]). No IO, no clock, no host
//! actions — every time-derived value (`age_ms`) is supplied by the
//! caller.
//!
//! T1.2 freezes this module's public API at its batch (B1) seal
//! (`DESIGN_P1.md` §3): downstream fibers consume it without editing any
//! file under this path.

pub mod age;
pub mod budget;
pub mod color;
pub mod error;
pub mod frame;
pub mod hysteresis;
pub mod rows;
pub mod spine;
pub mod sparkline;
pub mod staleness;

pub use age::{annotate_with_age, event_age_label, format_age};
pub use budget::{collapse, ActiveAlarm, AlarmBudgetResult, RenderedAlarm, ALARM_BUDGET};
pub use color::Color;
pub use error::RenderError;
pub use frame::TopicFrame;
pub use hysteresis::{Hysteresis3, HysteresisOutcome};
pub use rows::{render_rows, ActionableRow, RenderedRow, MAX_ACTIONABLE_ROWS};
pub use spine::{
    render_spine, AttentionCounts, DaemonState, ReceiptHead, SpineFrame, SpineInput, SpineLine,
};
pub use sparkline::{braille_sparkline, SPARKLINE_LEVELS};
pub use staleness::{Staleness, STALE_MULTIPLIER};
