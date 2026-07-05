//! The Universal Spine: a fixed 4-line frame every bay carries — session
//! identity, attention rollup, receipt-chain head, and a status/hint line
//! that turns red with a `DAEMON DOWN` banner the moment the daemon
//! degrades (`DESIGN_P1.md` §5 degradation-drill law: this is the one place
//! a red banner appears even when every individual bay glass is honestly
//! quiet).

use ll_core::ReceiptId;

use crate::renderkit::color::Color;
use crate::renderkit::staleness::Staleness;

/// Daemon connectivity as observed by the spine's own topic subscription —
/// distinct from any individual bay glass's staleness; this is the
/// substrate-wide signal (`DESIGN_P1.md` §5 criterion 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    /// The daemon is pushing fresh frames.
    Live,
    /// The daemon is reachable but frames are aging past cadence.
    Degraded,
    /// The daemon socket is unreachable — no frames at all.
    Down,
}

impl DaemonState {
    /// Returns the color this daemon state paints on the spine's status
    /// line.
    #[must_use]
    pub fn color(self) -> Color {
        match self {
            Self::Live => Color::DimWhite,
            Self::Degraded => Color::Amber,
            Self::Down => Color::Red,
        }
    }

    /// Returns the fixed status banner for this state, or `None` if there
    /// is nothing to announce (`Live`/`Degraded` fall back to whatever
    /// hint text the caller supplied).
    #[must_use]
    pub fn banner(self) -> Option<&'static str> {
        match self {
            Self::Live | Self::Degraded => None,
            Self::Down => Some("DAEMON DOWN"),
        }
    }
}

/// Rollup counts of active alarms by priority, shown on the spine's
/// attention line. `Journal`-priority alarms are deliberately not counted
/// here — they are non-actionable diagnostics, not attention items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AttentionCounts {
    /// Count of active `Critical`-priority alarms across the lattice.
    pub critical: usize,
    /// Count of active `High`-priority alarms across the lattice.
    pub high: usize,
    /// Count of active `Medium`-priority alarms across the lattice.
    pub medium: usize,
    /// Count of active `Low`-priority alarms across the lattice.
    pub low: usize,
}

impl AttentionCounts {
    /// Returns the sum of all four counts.
    #[must_use]
    pub fn total(self) -> usize {
        self.critical + self.high + self.medium + self.low
    }

    /// Returns `true` if every count is zero — the "quiet-dark" state.
    #[must_use]
    pub fn is_quiet(self) -> bool {
        self.total() == 0
    }

    /// Returns the color the spine's attention line should paint, driven
    /// by the highest-priority non-zero count.
    #[must_use]
    pub fn dominant_color(self) -> Color {
        if self.critical > 0 || self.high > 0 {
            Color::Red
        } else if self.medium > 0 {
            Color::Amber
        } else if self.low > 0 {
            Color::Cyan
        } else {
            Color::DimWhite
        }
    }
}

/// A short receipt-chain head reference shown on the spine's receipt line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptHead {
    /// The head receipt's id.
    pub id: ReceiptId,
    /// How old the head receipt is, in milliseconds.
    pub age_ms: u64,
}

/// The pure input state the Universal Spine renders from. Every
/// time-derived field (`age_ms` values) is supplied by the caller — this
/// crate never touches a clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpineInput {
    /// A short session identity label (e.g. session id + branch).
    pub session_label: String,
    /// Rolled-up active-alarm counts across the lattice.
    pub attention: AttentionCounts,
    /// The receipt-chain head, if the daemon has surfaced one yet.
    pub receipt_head: Option<ReceiptHead>,
    /// The expected cadence (in ms) at which the receipt-chain head should
    /// advance, used to classify `receipt_head`'s staleness.
    pub receipt_cadence_ms: u64,
    /// The daemon's own connectivity state.
    pub daemon: DaemonState,
    /// An optional drill-chord hint to show when the daemon is not down
    /// (`DESIGN_P1.md` §4 keyboard-fallback grammar).
    pub hint: Option<String>,
}

/// One rendered line of the Universal Spine: its text and paint color.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpineLine {
    /// The line's display text.
    pub text: String,
    /// The color to paint `text` with.
    pub color: Color,
}

/// The rendered 4-line Universal Spine frame: identity, attention,
/// receipt, status (in that fixed order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpineFrame {
    /// The spine's 4 fixed-order lines.
    pub lines: [SpineLine; 4],
}

impl SpineFrame {
    /// Returns `true` if every line paints [`Color::DimWhite`] — the
    /// "quiet-dark" healthy state a healthy fixture must render as.
    #[must_use]
    pub fn is_quiet_dark(&self) -> bool {
        self.lines.iter().all(|line| line.color == Color::DimWhite)
    }

    /// Returns `true` if any line paints an attention-bearing color
    /// (`Amber`/`Red`/`Violet`).
    #[must_use]
    pub fn has_attention(&self) -> bool {
        self.lines.iter().any(|line| line.color.is_attention_bearing())
    }
}

/// Renders the Universal Spine's fixed 4-line frame from `input`. Pure: no
/// IO, no clock — every time-derived field (`age_ms`) is read straight from
/// `input`.
#[must_use]
pub fn render_spine(input: &SpineInput) -> SpineFrame {
    let identity_line = SpineLine {
        text: format!("SESSION {}", input.session_label),
        color: Color::DimWhite,
    };

    let attention_line = SpineLine {
        text: if input.attention.is_quiet() {
            "ATTN quiet".to_string()
        } else {
            format!(
                "ATTN crit={} high={} med={} low={}",
                input.attention.critical, input.attention.high, input.attention.medium, input.attention.low
            )
        },
        color: input.attention.dominant_color(),
    };

    let receipt_line = render_receipt_line(input);

    let status_text = match input.daemon.banner() {
        Some(banner) => banner.to_string(),
        None => input.hint.clone().unwrap_or_default(),
    };
    let status_line = SpineLine {
        text: status_text,
        color: input.daemon.color(),
    };

    SpineFrame {
        lines: [identity_line, attention_line, receipt_line, status_line],
    }
}

/// Renders the spine's third (receipt-chain head) line.
fn render_receipt_line(input: &SpineInput) -> SpineLine {
    match &input.receipt_head {
        Some(head) => {
            let staleness = Staleness::from_age(head.age_ms, input.receipt_cadence_ms);
            let text = staleness.annotate(&format!("RECEIPT {}", head.id));
            let color = if staleness.is_stale() {
                staleness.color()
            } else {
                Color::DimWhite
            };
            SpineLine { text, color }
        }
        None => SpineLine {
            text: "RECEIPT none".to_string(),
            color: Color::Grey,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{render_spine, AttentionCounts, DaemonState, ReceiptHead, SpineInput};
    use crate::renderkit::color::Color;
    use ll_core::ReceiptId;

    fn healthy_input() -> SpineInput {
        SpineInput {
            session_label: "s-1 · main".to_string(),
            attention: AttentionCounts::default(),
            receipt_head: Some(ReceiptHead {
                id: ReceiptId::new("receipt-0001").expect("valid"),
                age_ms: 100,
            }),
            receipt_cadence_ms: 2000,
            daemon: DaemonState::Live,
            hint: None,
        }
    }

    #[test]
    fn healthy_input_renders_quiet_dark() {
        let frame = render_spine(&healthy_input());
        assert!(frame.is_quiet_dark());
        assert!(!frame.has_attention());
    }

    #[test]
    fn healthy_frame_has_exactly_four_lines() {
        let frame = render_spine(&healthy_input());
        assert_eq!(frame.lines.len(), 4);
    }

    #[test]
    fn identity_line_shows_the_session_label() {
        let frame = render_spine(&healthy_input());
        assert!(frame.lines[0].text.contains("s-1 · main"));
    }

    #[test]
    fn quiet_attention_line_says_quiet() {
        let frame = render_spine(&healthy_input());
        assert_eq!(frame.lines[1].text, "ATTN quiet");
    }

    #[test]
    fn nonzero_attention_line_shows_counts_and_reds_out() {
        let mut input = healthy_input();
        input.attention = AttentionCounts {
            critical: 1,
            high: 0,
            medium: 2,
            low: 0,
        };
        let frame = render_spine(&input);
        assert!(frame.lines[1].text.contains("crit=1"));
        assert!(frame.lines[1].text.contains("med=2"));
        assert_eq!(frame.lines[1].color, Color::Red);
    }

    #[test]
    fn medium_only_attention_paints_amber_not_red() {
        let mut input = healthy_input();
        input.attention = AttentionCounts {
            critical: 0,
            high: 0,
            medium: 3,
            low: 0,
        };
        let frame = render_spine(&input);
        assert_eq!(frame.lines[1].color, Color::Amber);
    }

    #[test]
    fn low_only_attention_paints_cyan() {
        let mut input = healthy_input();
        input.attention = AttentionCounts {
            critical: 0,
            high: 0,
            medium: 0,
            low: 5,
        };
        let frame = render_spine(&input);
        assert_eq!(frame.lines[1].color, Color::Cyan);
    }

    #[test]
    fn missing_receipt_head_renders_none_in_grey() {
        let mut input = healthy_input();
        input.receipt_head = None;
        let frame = render_spine(&input);
        assert_eq!(frame.lines[2].text, "RECEIPT none");
        assert_eq!(frame.lines[2].color, Color::Grey);
    }

    #[test]
    fn fresh_receipt_head_renders_id_in_dim_white() {
        let frame = render_spine(&healthy_input());
        assert!(frame.lines[2].text.contains("receipt-0001"));
        assert_eq!(frame.lines[2].color, Color::DimWhite);
    }

    #[test]
    fn stale_receipt_head_renders_grey_with_glyph_never_green() {
        let mut input = healthy_input();
        input.receipt_head = Some(ReceiptHead {
            id: ReceiptId::new("receipt-0002").expect("valid"),
            age_ms: 100_000,
        });
        let frame = render_spine(&input);
        assert_eq!(frame.lines[2].color, Color::Grey);
        assert!(frame.lines[2].text.contains("⟨stale⟩"));
        assert!(!frame.lines[2].color.as_str().contains("green"));
    }

    #[test]
    fn daemon_down_renders_red_banner_on_status_line() {
        let mut input = healthy_input();
        input.daemon = DaemonState::Down;
        let frame = render_spine(&input);
        assert_eq!(frame.lines[3].text, "DAEMON DOWN");
        assert_eq!(frame.lines[3].color, Color::Red);
        assert!(frame.has_attention());
    }

    #[test]
    fn daemon_down_overrides_any_supplied_hint() {
        let mut input = healthy_input();
        input.daemon = DaemonState::Down;
        input.hint = Some("→ Alt+4".to_string());
        let frame = render_spine(&input);
        assert_eq!(frame.lines[3].text, "DAEMON DOWN");
    }

    #[test]
    fn live_daemon_with_hint_shows_the_hint_on_status_line() {
        let mut input = healthy_input();
        input.hint = Some("→ Alt+4".to_string());
        let frame = render_spine(&input);
        assert_eq!(frame.lines[3].text, "→ Alt+4");
        assert_eq!(frame.lines[3].color, Color::DimWhite);
    }

    #[test]
    fn live_daemon_with_no_hint_renders_empty_status_line() {
        let frame = render_spine(&healthy_input());
        assert_eq!(frame.lines[3].text, "");
    }

    #[test]
    fn degraded_daemon_paints_amber_status_color() {
        let mut input = healthy_input();
        input.daemon = DaemonState::Degraded;
        let frame = render_spine(&input);
        assert_eq!(frame.lines[3].color, Color::Amber);
        assert!(frame.lines[3].text.is_empty());
    }

    #[test]
    fn is_quiet_dark_false_when_any_line_has_color() {
        let mut input = healthy_input();
        input.daemon = DaemonState::Down;
        let frame = render_spine(&input);
        assert!(!frame.is_quiet_dark());
    }

    #[test]
    fn attention_counts_total_sums_all_four_fields() {
        let counts = AttentionCounts {
            critical: 1,
            high: 2,
            medium: 3,
            low: 4,
        };
        assert_eq!(counts.total(), 10);
    }

    #[test]
    fn attention_counts_default_is_quiet() {
        assert!(AttentionCounts::default().is_quiet());
    }

    #[test]
    fn daemon_state_banner_only_present_for_down() {
        assert!(DaemonState::Live.banner().is_none());
        assert!(DaemonState::Degraded.banner().is_none());
        assert_eq!(DaemonState::Down.banner(), Some("DAEMON DOWN"));
    }

    #[test]
    fn daemon_state_colors_are_distinct() {
        assert_eq!(DaemonState::Live.color(), Color::DimWhite);
        assert_eq!(DaemonState::Degraded.color(), Color::Amber);
        assert_eq!(DaemonState::Down.color(), Color::Red);
    }
}
