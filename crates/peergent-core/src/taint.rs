//! Pure taint / Rule-of-Two policy shared by daemon, store, and tests.
//!
//! No I/O or persistence here: the daemon derives labels from persisted flags,
//! the durable conversation latch, and turn-correlated connector use rows, then
//! applies this deterministic truth table at action boundaries.

/// One of the three Rule-of-Two legs (Meta “Agents Rule of Two”, 2025-10-31).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintLeg {
    /// Processes untrustworthy input (peer text, untrusted tool output, etc.).
    UntrustedInput,
    /// Accesses sensitive systems/private data (e.g. granted calendar reads).
    SensitiveAccess,
    /// Changes state or communicates externally (message delivery/Postbox queue).
    ExternalEgress,
}

/// Which Rule-of-Two legs are present at an action boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleOfTwoInput {
    pub untrusted_input: bool,
    pub sensitive_access: bool,
    pub external_egress: bool,
}

/// Deterministic Rule-of-Two outcome. `Deny` is reserved for future closed
/// boundaries; the base truth table allows 0–2 legs and requires explicit human
/// approval when all three legs are present (never autonomous auto-send).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOfTwoDecision {
    Allow,
    RequireHumanApproval,
    Deny,
}

/// Evaluate the Rule-of-Two truth table: 0–2 legs allowed, 3 legs require
/// per-action human approval.
pub const fn evaluate_rule_of_two(input: &RuleOfTwoInput) -> RuleOfTwoDecision {
    let legs =
        input.untrusted_input as u8 + input.sensitive_access as u8 + input.external_egress as u8;
    if legs >= 3 {
        RuleOfTwoDecision::RequireHumanApproval
    } else {
        RuleOfTwoDecision::Allow
    }
}

/// Hostile taint state derived from deterministic tripwires and the durable
/// conversation latch. Tighten-only: hostile taint blocks automated sensitive
/// reads and automatic template egress until a human resets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostileTaint {
    None,
    CurrentTurnFlagged,
    StickyConversationTaint,
    Both,
}

impl HostileTaint {
    /// Stable closed label (current-turn flags win over sticky latch when both).
    pub const fn closed_code(self) -> Option<&'static str> {
        match self {
            HostileTaint::None => None,
            HostileTaint::CurrentTurnFlagged | HostileTaint::Both => Some("flagged_inbound"),
            HostileTaint::StickyConversationTaint => Some("tainted_context"),
        }
    }

    pub const fn is_tainted(self) -> bool {
        !matches!(self, HostileTaint::None)
    }

    pub const fn blocks_automated_sensitive_read(self) -> bool {
        self.is_tainted()
    }

    pub const fn blocks_template_autosend(self) -> bool {
        self.is_tainted()
    }
}

/// Closed helper: hostile taint blocks automated sensitive reads (broker tool).
pub const fn hostile_taint_blocks_automated_sensitive_read(taint: HostileTaint) -> bool {
    taint.blocks_automated_sensitive_read()
}

/// Closed helper: hostile taint blocks automatic template egress.
pub const fn hostile_taint_blocks_template_autosend(taint: HostileTaint) -> bool {
    taint.blocks_template_autosend()
}

/// Closed code for a hostile taint state (`None` when clean).
pub const fn hostile_taint_code(taint: HostileTaint) -> Option<&'static str> {
    taint.closed_code()
}

/// Whether a human approval may atomically clear the durable conversation latch:
/// only holds directly tied to the flagged message (`flagged_inbound`), created
/// at or after the latch was set, and whose snapshotted flagged-message link
/// equals the current latch's flagged message id. Old pending drafts, drafts
/// held for an older flagged message after a newer latch, and tainted/rule-of-two
/// holds authorize one send only and never reset taint.
pub fn approval_clears_taint(
    trigger: &str,
    approval_created_at_ms: u64,
    latch_set_at_ms: u64,
    approval_flagged_message_id: Option<&str>,
    latch_flagged_message_id: &str,
) -> bool {
    trigger == "flagged_inbound"
        && approval_created_at_ms >= latch_set_at_ms
        && approval_flagged_message_id == Some(latch_flagged_message_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truth_table_counts_legs() {
        let all = [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ];
        for (untrusted_input, sensitive_access, external_egress) in all {
            let input = RuleOfTwoInput {
                untrusted_input,
                sensitive_access,
                external_egress,
            };
            let legs =
                u8::from(untrusted_input) + u8::from(sensitive_access) + u8::from(external_egress);
            assert_eq!(
                evaluate_rule_of_two(&input),
                if legs == 3 {
                    RuleOfTwoDecision::RequireHumanApproval
                } else {
                    RuleOfTwoDecision::Allow
                }
            );
        }
    }

    #[test]
    fn hostile_labels_are_closed() {
        assert_eq!(hostile_taint_code(HostileTaint::None), None);
        assert_eq!(
            hostile_taint_code(HostileTaint::CurrentTurnFlagged),
            Some("flagged_inbound")
        );
        assert_eq!(
            hostile_taint_code(HostileTaint::StickyConversationTaint),
            Some("tainted_context")
        );
        assert_eq!(
            hostile_taint_code(HostileTaint::Both),
            Some("flagged_inbound")
        );
        assert!(!hostile_taint_blocks_automated_sensitive_read(
            HostileTaint::None
        ));
        assert!(hostile_taint_blocks_template_autosend(
            HostileTaint::StickyConversationTaint
        ));
    }
}
