//! T4.2's typed dispatch-command shape: the unit [`super::queue::DispatchQueue`]
//! coalesces, paces, and delivers.
//!
//! Kept in its own file, per this crate's own module docs ("may add further
//! files under this directory, e.g. a `command` module for the typed
//! command shape") — [`super::queue`] imports this type rather than
//! declaring it inline, keeping the queue engine's own file focused on
//! scheduling.

/// One typed command entering the dispatch pipeline: which pane it
/// targets, which task (if any) it serves, the literal payload text to
/// deliver, and the caller-supplied tick at which it was queued.
///
/// This crate stays IO-free (the tick-clock scar this habitat already
/// carries scar tissue for —
/// `reference_injection_causal_chain_tick_clock_bug` in the operator's own
/// memory corpus): exactly like
/// [`ll_agent::authority::precedence::HookEvent::observed_at`],
/// `queued_at_ms` is a plain, caller-supplied tick value in whatever unit
/// the caller's own clock reads, never something this type or
/// [`super::queue::DispatchQueue`] reads itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchCommand {
    /// This command's stable, unique identifier (mirrors
    /// [`crate::blackboard::schema::DispatchQueueRow::dispatch_id`]).
    pub dispatch_id: String,
    /// The pane this command targets.
    pub pane_id: String,
    /// The task this command serves, if any.
    pub task_id: Option<String>,
    /// The literal payload text to deliver to the pane.
    pub payload: String,
    /// The caller-supplied tick at which this command was queued (used to
    /// derive an unsealed dispatch's age for
    /// [`crate::attention_budget::escalation::escalate`] — see
    /// [`super::queue::DispatchQueue::dispatch_one`]'s docs).
    pub queued_at_ms: u64,
}

impl DispatchCommand {
    /// Builds a new dispatch command targeting `pane_id`, with no task
    /// association yet (attach one via [`Self::with_task_id`]).
    #[must_use]
    pub fn new(
        dispatch_id: impl Into<String>,
        pane_id: impl Into<String>,
        payload: impl Into<String>,
        queued_at_ms: u64,
    ) -> Self {
        Self {
            dispatch_id: dispatch_id.into(),
            pane_id: pane_id.into(),
            task_id: None,
            payload: payload.into(),
            queued_at_ms,
        }
    }

    /// Attaches the task this command serves, returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_task_id(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }

    /// Returns this command's payload length, in bytes (not chars — a
    /// multi-byte UTF-8 payload's `payload_len` is its `str::len()`, the
    /// same "bytes sent" unit [`super::queue::DispatchOutcome::bytes_sent`]
    /// reports).
    #[must_use]
    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }
}

#[cfg(test)]
mod tests {
    use super::DispatchCommand;

    // ---- construction -------------------------------------------------------

    #[test]
    fn new_sets_dispatch_id_pane_id_payload_and_queued_at() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 42);
        assert_eq!(cmd.dispatch_id, "d1");
        assert_eq!(cmd.pane_id, "pane-1");
        assert_eq!(cmd.payload, "hello");
        assert_eq!(cmd.queued_at_ms, 42);
    }

    #[test]
    fn new_leaves_task_id_unset() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 0);
        assert_eq!(cmd.task_id, None);
    }

    #[test]
    fn new_accepts_owned_strings_and_str_slices_interchangeably() {
        let owned = DispatchCommand::new("d1".to_string(), "pane-1".to_string(), "hi".to_string(), 0);
        let borrowed = DispatchCommand::new("d1", "pane-1", "hi", 0);
        assert_eq!(owned, borrowed);
    }

    // ---- with_task_id --------------------------------------------------------

    #[test]
    fn with_task_id_attaches_a_task() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 0).with_task_id("task-1");
        assert_eq!(cmd.task_id, Some("task-1".to_string()));
    }

    #[test]
    fn with_task_id_returns_self_for_chaining() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 0).with_task_id("task-1");
        assert_eq!(cmd.dispatch_id, "d1");
        assert_eq!(cmd.pane_id, "pane-1");
    }

    #[test]
    fn with_task_id_can_replace_a_previously_attached_task() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 0)
            .with_task_id("task-1")
            .with_task_id("task-2");
        assert_eq!(cmd.task_id, Some("task-2".to_string()));
    }

    // ---- payload_len -----------------------------------------------------------

    #[test]
    fn payload_len_matches_ascii_byte_count() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hello", 0);
        assert_eq!(cmd.payload_len(), 5);
    }

    #[test]
    fn payload_len_is_zero_for_an_empty_payload() {
        let cmd = DispatchCommand::new("d1", "pane-1", "", 0);
        assert_eq!(cmd.payload_len(), 0);
    }

    #[test]
    fn payload_len_counts_bytes_not_chars_for_multi_byte_utf8() {
        // "é" is 2 bytes in UTF-8 but 1 char; payload_len must report the
        // byte count (the unit DispatchOutcome::bytes_sent reports), not
        // the char count.
        let cmd = DispatchCommand::new("d1", "pane-1", "café", 0);
        assert_eq!(cmd.payload_len(), 5);
        assert_eq!("café".chars().count(), 4);
    }

    // ---- equality / clone -------------------------------------------------------

    #[test]
    fn commands_with_identical_fields_are_equal() {
        let a = DispatchCommand::new("d1", "pane-1", "hi", 10);
        let b = DispatchCommand::new("d1", "pane-1", "hi", 10);
        assert_eq!(a, b);
    }

    #[test]
    fn commands_differing_only_by_dispatch_id_are_not_equal() {
        let a = DispatchCommand::new("d1", "pane-1", "hi", 10);
        let b = DispatchCommand::new("d2", "pane-1", "hi", 10);
        assert_ne!(a, b);
    }

    #[test]
    fn commands_differing_only_by_queued_at_are_not_equal() {
        let a = DispatchCommand::new("d1", "pane-1", "hi", 10);
        let b = DispatchCommand::new("d1", "pane-1", "hi", 11);
        assert_ne!(a, b);
    }

    #[test]
    fn clone_produces_an_equal_independent_value() {
        let a = DispatchCommand::new("d1", "pane-1", "hi", 10).with_task_id("task-1");
        let cloned = a.clone();
        assert_eq!(a, cloned);
    }

    #[test]
    fn debug_output_contains_the_dispatch_id() {
        let cmd = DispatchCommand::new("d1", "pane-1", "hi", 10);
        assert!(format!("{cmd:?}").contains("d1"));
    }
}
