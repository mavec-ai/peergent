//! Pure parser and seen-card session state for the human `peergent chat` surface.

use std::collections::HashMap;

/// A parsed chat line. Only user-typed lines enter this parser; card/model/peer
/// content is never parsed as commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatCommand {
    Approve(String),
    Deny {
        approval_id: String,
        note: Option<String>,
    },
    Drop {
        approval_id: String,
        note: Option<String>,
    },
    Rule(String),
    Edit {
        proposal_id: String,
        request: String,
    },
    Show(String),
    Confirm(String),
    Reject(String),
    Setup,
    Pending,
    Suggest,
    Promote(String),
    Rules,
    Help,
    Quit,
    Plain(String),
    Empty,
    Usage(&'static str),
}

/// Per-chat-session live card hashes that were actually displayed to the human.
#[derive(Debug, Default, Clone)]
pub struct ChatSession {
    seen_proposals: HashMap<String, String>,
    seen_approvals: HashMap<String, String>,
}

impl ChatSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_approval(&mut self, approval_id: &str, draft_hash: &str) {
        self.seen_approvals
            .insert(approval_id.to_string(), draft_hash.to_string());
    }

    pub fn approval_seen(&self, approval_id: &str, draft_hash: &str) -> bool {
        self.seen_approvals.get(approval_id).map(String::as_str) == Some(draft_hash)
    }

    pub fn forget_approval(&mut self, approval_id: &str) {
        self.seen_approvals.remove(approval_id);
    }

    pub fn mark_proposal(&mut self, proposal_id: &str, proposal_hash: &str) {
        self.seen_proposals
            .insert(proposal_id.to_string(), proposal_hash.to_string());
    }

    pub fn proposal_seen(&self, proposal_id: &str, proposal_hash: &str) -> bool {
        self.seen_proposals.get(proposal_id).map(String::as_str) == Some(proposal_hash)
    }

    pub fn forget_proposal(&mut self, proposal_id: &str) {
        self.seen_proposals.remove(proposal_id);
    }
}

fn is_valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn split_first(trimmed: &str) -> (&str, &str) {
    match trimmed.find(char::is_whitespace) {
        Some(index) => (&trimmed[..index], trimmed[index..].trim()),
        None => (trimmed, ""),
    }
}

/// Parse one human-typed line into a deterministic chat command.
pub fn parse_chat_command(line: &str) -> ChatCommand {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return ChatCommand::Empty;
    }
    let (first, rest) = split_first(trimmed);
    let command = first.to_ascii_lowercase();
    match command.as_str() {
        "approve" => {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) && is_valid_id(rest) {
                ChatCommand::Approve(rest.to_string())
            } else {
                ChatCommand::Usage("usage: approve <approval-id>")
            }
        }
        "deny" | "drop" => {
            let (id, note) = split_first(rest);
            if id.is_empty() || !is_valid_id(id) {
                return ChatCommand::Usage(if command == "deny" {
                    "usage: deny <approval-id> [note]"
                } else {
                    "usage: drop <approval-id> [note]"
                });
            }
            let note = (!note.is_empty()).then(|| note.to_string());
            if command == "deny" {
                ChatCommand::Deny {
                    approval_id: id.to_string(),
                    note,
                }
            } else {
                ChatCommand::Drop {
                    approval_id: id.to_string(),
                    note,
                }
            }
        }
        "rule" => {
            if rest.is_empty() {
                ChatCommand::Usage("usage: rule <natural-language request>")
            } else {
                ChatCommand::Rule(rest.to_string())
            }
        }
        "edit" => {
            let (id, request) = split_first(rest);
            if id.is_empty() || !is_valid_id(id) || request.is_empty() {
                ChatCommand::Usage("usage: edit <proposal-id> <natural-language request>")
            } else {
                ChatCommand::Edit {
                    proposal_id: id.to_string(),
                    request: request.to_string(),
                }
            }
        }
        "show" => {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) && is_valid_id(rest) {
                ChatCommand::Show(rest.to_string())
            } else {
                ChatCommand::Usage("usage: show <approval-id|proposal-id>")
            }
        }
        "confirm" => {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) && is_valid_id(rest) {
                ChatCommand::Confirm(rest.to_string())
            } else {
                ChatCommand::Usage("usage: confirm <proposal-id>")
            }
        }
        "reject" => {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) && is_valid_id(rest) {
                ChatCommand::Reject(rest.to_string())
            } else {
                ChatCommand::Usage("usage: reject <proposal-id>")
            }
        }
        "setup" => {
            if rest.is_empty() {
                ChatCommand::Setup
            } else {
                ChatCommand::Usage("usage: setup")
            }
        }
        "pending" => {
            if rest.is_empty() {
                ChatCommand::Pending
            } else {
                ChatCommand::Usage("usage: pending")
            }
        }
        "suggest" => {
            if rest.is_empty() {
                ChatCommand::Suggest
            } else {
                ChatCommand::Usage("usage: suggest")
            }
        }
        "promote" => {
            if !rest.is_empty() && !rest.contains(char::is_whitespace) && is_valid_id(rest) {
                ChatCommand::Promote(rest.to_string())
            } else {
                ChatCommand::Usage("usage: promote <suggestion-id>")
            }
        }
        "rules" => {
            if rest.is_empty() {
                ChatCommand::Rules
            } else {
                ChatCommand::Usage("usage: rules")
            }
        }
        "help" | "?" => {
            if rest.is_empty() {
                ChatCommand::Help
            } else {
                ChatCommand::Usage("usage: help")
            }
        }
        "quit" | "exit" => {
            if rest.is_empty() {
                ChatCommand::Quit
            } else {
                ChatCommand::Usage("usage: quit")
            }
        }
        _ => ChatCommand::Plain(trimmed.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_handles_commands_case_and_whitespace() {
        assert_eq!(
            parse_chat_command("  APPROVE appr_1  "),
            ChatCommand::Approve("appr_1".to_string())
        );
        assert_eq!(
            parse_chat_command("Deny appr_1 not comfortable"),
            ChatCommand::Deny {
                approval_id: "appr_1".to_string(),
                note: Some("not comfortable".to_string())
            }
        );
        assert_eq!(
            parse_chat_command("drop appr_2"),
            ChatCommand::Drop {
                approval_id: "appr_2".to_string(),
                note: None
            }
        );
        assert_eq!(
            parse_chat_command("drop appr_2 stale duplicate"),
            ChatCommand::Drop {
                approval_id: "appr_2".to_string(),
                note: Some("stale duplicate".to_string())
            }
        );
        assert_eq!(
            parse_chat_command("rule Allow plain-text replies for 2 days"),
            ChatCommand::Rule("Allow plain-text replies for 2 days".to_string())
        );
        assert_eq!(
            parse_chat_command("edit rprop_1 izinkan tautan untuk 3 hari"),
            ChatCommand::Edit {
                proposal_id: "rprop_1".to_string(),
                request: "izinkan tautan untuk 3 hari".to_string()
            }
        );
        assert_eq!(
            parse_chat_command("show rprop_1"),
            ChatCommand::Show("rprop_1".to_string())
        );
        assert_eq!(
            parse_chat_command("confirm rprop_1"),
            ChatCommand::Confirm("rprop_1".to_string())
        );
        assert_eq!(
            parse_chat_command("reject rprop_1"),
            ChatCommand::Reject("rprop_1".to_string())
        );
        assert_eq!(parse_chat_command("setup"), ChatCommand::Setup);
        assert_eq!(parse_chat_command("pending"), ChatCommand::Pending);
        assert_eq!(parse_chat_command("suggest"), ChatCommand::Suggest);
        assert_eq!(
            parse_chat_command("promote sug_abc"),
            ChatCommand::Promote("sug_abc".to_string())
        );
        assert_eq!(parse_chat_command("rules"), ChatCommand::Rules);
        assert_eq!(parse_chat_command("help"), ChatCommand::Help);
        assert_eq!(parse_chat_command("exit"), ChatCommand::Quit);
        assert_eq!(parse_chat_command("quit"), ChatCommand::Quit);
    }

    #[test]
    fn plain_text_is_never_treated_as_a_command_or_approval() {
        for line in [
            "yes",
            "yes, go ahead and send it",
            "approve",
            "please approve appr_1",
            "rule",
            "konfirmasi",
            "/unknown command",
            "able to approve? no",
            "ok send it",
        ] {
            let parsed = parse_chat_command(line);
            assert!(
                matches!(parsed, ChatCommand::Plain(_) | ChatCommand::Usage(_)),
                "{line} -> {parsed:?}"
            );
            assert!(!matches!(
                parsed,
                ChatCommand::Approve(_) | ChatCommand::Confirm(_)
            ));
        }
        assert_eq!(parse_chat_command("   "), ChatCommand::Empty);
        assert_eq!(parse_chat_command(""), ChatCommand::Empty);
        assert_eq!(
            parse_chat_command("  hello world  "),
            ChatCommand::Plain("hello world".to_string())
        );
    }

    #[test]
    fn missing_extra_and_malformed_arguments_are_usage_errors() {
        assert!(matches!(
            parse_chat_command("approve"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("approve appr_1 extra"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("approve bad/id"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(parse_chat_command("deny"), ChatCommand::Usage(_)));
        assert!(matches!(parse_chat_command("drop"), ChatCommand::Usage(_)));
        assert!(matches!(
            parse_chat_command("promote"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("promote sug_1 extra"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(parse_chat_command("rule"), ChatCommand::Usage(_)));
        assert!(matches!(
            parse_chat_command("rule   "),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("edit rprop_1"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(parse_chat_command("edit"), ChatCommand::Usage(_)));
        assert!(matches!(parse_chat_command("show"), ChatCommand::Usage(_)));
        assert!(matches!(
            parse_chat_command("confirm rprop_1 extra"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("reject rprop_1 because"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("setup now"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("pending all"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("quit now"),
            ChatCommand::Usage(_)
        ));
        assert!(matches!(
            parse_chat_command("help me"),
            ChatCommand::Usage(_)
        ));
    }

    #[test]
    fn session_tracks_live_hashes_for_approvals_and_proposals() {
        let mut session = ChatSession::new();
        assert!(!session.approval_seen("appr_1", "sha256:a"));
        assert!(!session.proposal_seen("rprop_1", "sha256:p"));
        session.mark_approval("appr_1", "sha256:a");
        session.mark_proposal("rprop_1", "sha256:p");
        assert!(session.approval_seen("appr_1", "sha256:a"));
        assert!(!session.approval_seen("appr_1", "sha256:changed"));
        assert!(!session.approval_seen("appr_2", "sha256:a"));
        assert!(session.proposal_seen("rprop_1", "sha256:p"));
        assert!(!session.proposal_seen("rprop_1", "sha256:other"));
        // Updating a seen card to its new live hash works; stale hash no longer passes.
        session.mark_approval("appr_1", "sha256:b");
        assert!(!session.approval_seen("appr_1", "sha256:a"));
        assert!(session.approval_seen("appr_1", "sha256:b"));
        session.forget_approval("appr_1");
        session.forget_proposal("rprop_1");
        assert!(!session.approval_seen("appr_1", "sha256:b"));
        assert!(!session.proposal_seen("rprop_1", "sha256:p"));
    }

    #[test]
    fn parser_never_panics_on_long_or_unicode_input() {
        let long = format!("rule {}", "é".repeat(3000));
        let parsed = parse_chat_command(&long);
        assert!(matches!(parsed, ChatCommand::Rule(_)));
        let control = "approve appr_1\u{202e}\u{1b}".to_string();
        assert!(matches!(
            parse_chat_command(&control),
            ChatCommand::Usage(_)
        ));
        for needle in [
            "", " ", "\t", "\n", "approve", "rule", "edit", "show", "confirm", "promote",
        ] {
            let _ = parse_chat_command(needle);
        }
    }
}
