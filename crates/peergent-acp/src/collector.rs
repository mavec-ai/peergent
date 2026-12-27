//! Pure collector for one ACP prompt turn: streamed text, tool-call metadata,
//! permission denials, and stop-reason classification.

use std::collections::{HashMap, HashSet};

use agent_client_protocol::v1::schema::{
    ContentBlock, PermissionOption, PermissionOptionId, PermissionOptionKind,
    RequestPermissionOutcome, RequestPermissionRequest, RequestPermissionResponse,
    SelectedPermissionOutcome, SessionNotification, SessionUpdate, StopReason, ToolKind,
};

use crate::{
    error::AcpError,
    prompt::{NO_REPLY_SENTINEL, sanitize_text, sanitize_title, truncate_for_budget},
    types::{
        AcpAgentInfo, AcpDraftText, AcpOutput, AcpPermissionDenial, AcpStopReason,
        PermissionDecision,
    },
};

/// Maximum characters of agent message text collected for one draft.
pub const MAX_ACP_OUTPUT_CHARS: usize = 16_000;
/// Maximum denial records kept per run (the total count is tracked separately).
pub const MAX_ACP_PERMISSION_EVENTS: usize = 64;
/// Maximum distinct tool-call ids tracked per run.
pub const MAX_ACP_TOOL_CALL_IDS: usize = 256;
const MAX_TOOL_CALL_ID_CHARS: usize = 128;
const MAX_AGENT_INFO_CHARS: usize = 120;

#[derive(Debug, Default, Clone)]
struct CachedTool {
    title: Option<String>,
    kind: Option<String>,
}

/// Mutable state for one run, shared between the SDK callbacks and the supervisor.
#[derive(Debug, Default)]
pub(crate) struct RunCollector {
    session_id: Option<String>,
    pub(crate) agent_info: Option<AcpAgentInfo>,
    pub(crate) stop_reason: Option<StopReason>,
    pub(crate) protocol_version_mismatch: Option<u16>,
    text: String,
    text_chars: usize,
    pub(crate) output_overflow: bool,
    pub(crate) oversized_frame: bool,
    pub(crate) stream_overflow: bool,
    tool_call_ids: HashSet<String>,
    tool_meta: HashMap<String, CachedTool>,
    pub(crate) permission_denials: Vec<AcpPermissionDenial>,
    pub(crate) permission_denied_count: u32,
}

impl RunCollector {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set_session(&mut self, session_id: &str) {
        self.session_id = Some(session_id.to_string());
    }

    /// Handle a `session/update` notification (session-id scoped).
    pub(crate) fn on_notification(&mut self, notification: &SessionNotification) {
        if self.session_id.as_deref() != Some(notification.session_id.0.as_ref()) {
            return;
        }
        match &notification.update {
            SessionUpdate::AgentMessageChunk(chunk) => {
                if let ContentBlock::Text(text) = &chunk.content {
                    self.push_text(&text.text);
                }
            }
            SessionUpdate::ToolCall(tool_call) => {
                self.record_tool_call(
                    tool_call.tool_call_id.0.as_ref(),
                    Some(tool_call.title.as_str()),
                    Some(tool_kind_name(&tool_call.kind)),
                );
            }
            SessionUpdate::ToolCallUpdate(update) => {
                let kind = update.fields.kind.as_ref().map(tool_kind_name);
                self.record_tool_call(
                    update.tool_call_id.0.as_ref(),
                    update.fields.title.as_deref(),
                    kind,
                );
            }
            _ => {}
        }
    }

    fn push_text(&mut self, chunk: &str) {
        if self.output_overflow {
            return;
        }
        let chars = chunk.chars().count();
        if self.text_chars.saturating_add(chars) > MAX_ACP_OUTPUT_CHARS {
            self.output_overflow = true;
            return;
        }
        self.text.push_str(chunk);
        self.text_chars += chars;
    }

    fn record_tool_call(&mut self, raw_id: &str, title: Option<&str>, kind: Option<&str>) {
        let id = sanitize_text(raw_id.trim(), MAX_TOOL_CALL_ID_CHARS);
        if id.is_empty() {
            return;
        }
        if !self.tool_call_ids.contains(&id) {
            if self.tool_call_ids.len() >= MAX_ACP_TOOL_CALL_IDS {
                return;
            }
            self.tool_call_ids.insert(id.clone());
        }
        let entry = self.tool_meta.entry(id).or_default();
        if let Some(title) = title.and_then(sanitize_title) {
            entry.title = Some(title);
        }
        if let Some(kind) = kind {
            entry.kind = Some(sanitize_text(kind, MAX_AGENT_INFO_CHARS));
        }
    }

    /// Number of distinct tool calls tracked (bounded by [`MAX_ACP_TOOL_CALL_IDS`]).
    pub(crate) fn tool_calls(&self) -> u32 {
        self.tool_call_ids.len() as u32
    }

    /// Answer a `session/request_permission` with a denial, recording sanitized details.
    pub(crate) fn answer_permission(
        &mut self,
        request: &RequestPermissionRequest,
    ) -> RequestPermissionResponse {
        let (decision, selected) = denial_choice(&request.options);
        let cache_key = sanitize_text(
            request.tool_call.tool_call_id.0.as_ref().trim(),
            MAX_TOOL_CALL_ID_CHARS,
        );
        let cached = self.tool_meta.get(&cache_key);
        let title = request
            .tool_call
            .fields
            .title
            .as_deref()
            .and_then(sanitize_title)
            .or_else(|| cached.and_then(|entry| entry.title.clone()));
        let kind = request
            .tool_call
            .fields
            .kind
            .as_ref()
            .map(tool_kind_name)
            .map(str::to_string)
            .or_else(|| cached.and_then(|entry| entry.kind.clone()));

        self.permission_denied_count = self.permission_denied_count.saturating_add(1);
        if self.permission_denials.len() < MAX_ACP_PERMISSION_EVENTS {
            self.permission_denials.push(AcpPermissionDenial {
                title,
                kind,
                decision,
            });
        }

        let outcome = match selected {
            Some(option_id) => {
                RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(option_id))
            }
            None => RequestPermissionOutcome::Cancelled,
        };
        RequestPermissionResponse::new(outcome)
    }

    /// Classify the completed turn into an output or an error.
    ///
    /// Output overflow takes precedence over the stop reason (fail closed).
    pub(crate) fn classify(&self) -> Result<AcpOutput, AcpError> {
        if self.output_overflow {
            return Err(AcpError::OutputTooLarge {
                limit: MAX_ACP_OUTPUT_CHARS,
            });
        }
        let Some(stop) = &self.stop_reason else {
            return Err(AcpError::Protocol(
                "agent ended the turn without a stop reason".to_string(),
            ));
        };
        match stop {
            StopReason::EndTurn => {
                let text = self.text.trim();
                let draft = if text.is_empty() || text.eq_ignore_ascii_case(NO_REPLY_SENTINEL) {
                    AcpDraftText::NoReply
                } else {
                    AcpDraftText::Reply(text.to_string())
                };
                Ok(AcpOutput {
                    draft,
                    stop_reason: AcpStopReason::EndTurn,
                    agent_info: self.agent_info.clone(),
                })
            }
            StopReason::Refusal => Ok(AcpOutput {
                draft: AcpDraftText::NoReply,
                stop_reason: AcpStopReason::Refusal,
                agent_info: self.agent_info.clone(),
            }),
            other => Err(AcpError::UnexpectedStop(stop_reason_label(other))),
        }
    }
}

/// Choose the denial response for the offered permission options.
///
/// Prefers `reject_always`, then `reject_once`, else `cancelled`. Allow options are
/// never selected.
pub(crate) fn denial_choice(
    options: &[PermissionOption],
) -> (PermissionDecision, Option<PermissionOptionId>) {
    let pick = |kind: PermissionOptionKind| {
        options
            .iter()
            .find(|option| option.kind == kind)
            .map(|option| option.option_id.clone())
    };
    if let Some(id) = pick(PermissionOptionKind::RejectAlways) {
        return (PermissionDecision::RejectedAlways, Some(id));
    }
    if let Some(id) = pick(PermissionOptionKind::RejectOnce) {
        return (PermissionDecision::RejectedOnce, Some(id));
    }
    (PermissionDecision::Cancelled, None)
}

/// Build sanitized [`AcpAgentInfo`] from an initialize response implementation block.
pub(crate) fn sanitize_agent_info(
    info: &agent_client_protocol::v1::schema::Implementation,
) -> AcpAgentInfo {
    AcpAgentInfo {
        name: sanitize_text(info.name.trim(), MAX_AGENT_INFO_CHARS),
        title: info
            .title
            .as_deref()
            .and_then(sanitize_title)
            .map(|title| truncate_for_budget(&title, MAX_AGENT_INFO_CHARS)),
        version: sanitize_text(info.version.trim(), MAX_AGENT_INFO_CHARS),
    }
}

fn stop_reason_label(stop: &StopReason) -> String {
    match stop {
        StopReason::MaxTokens => "max_tokens".to_string(),
        StopReason::MaxTurnRequests => "max_turn_requests".to_string(),
        StopReason::Cancelled => "cancelled".to_string(),
        StopReason::EndTurn => "end_turn".to_string(),
        StopReason::Refusal => "refusal".to_string(),
        other => sanitize_text(&format!("{other:?}"), 64),
    }
}

fn tool_kind_name(kind: &ToolKind) -> &'static str {
    match kind {
        ToolKind::Read => "read",
        ToolKind::Edit => "edit",
        ToolKind::Delete => "delete",
        ToolKind::Move => "move",
        ToolKind::Search => "search",
        ToolKind::Execute => "execute",
        ToolKind::Think => "think",
        ToolKind::Fetch => "fetch",
        ToolKind::SwitchMode => "switch_mode",
        ToolKind::Other => "other",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::v1::schema::{
        ContentChunk, Implementation, PermissionOption, PermissionOptionKind, SessionId,
        SessionNotification, SessionUpdate, TextContent, ToolCall, ToolCallId, ToolCallUpdate,
        ToolCallUpdateFields,
    };

    fn options(kinds: &[(&str, PermissionOptionKind)]) -> Vec<PermissionOption> {
        kinds
            .iter()
            .map(|(id, kind)| PermissionOption::new(id.to_string(), id.to_string(), *kind))
            .collect()
    }

    fn session_notification(update: SessionUpdate) -> SessionNotification {
        SessionNotification::new(SessionId::new("sess-1"), update)
    }

    fn chunk(text: &str) -> SessionNotification {
        session_notification(SessionUpdate::AgentMessageChunk(ContentChunk::new(
            ContentBlock::Text(TextContent::new(text)),
        )))
    }

    #[test]
    fn denial_choice_never_selects_allow_options() {
        let allow_only = options(&[
            ("allow", PermissionOptionKind::AllowOnce),
            ("always", PermissionOptionKind::AllowAlways),
        ]);
        let (decision, selected) = denial_choice(&allow_only);
        assert_eq!(decision, PermissionDecision::Cancelled);
        assert!(selected.is_none());
        assert_eq!(decision.as_str(), "cancelled");

        let mixed = options(&[
            ("allow", PermissionOptionKind::AllowOnce),
            ("once", PermissionOptionKind::RejectOnce),
            ("always", PermissionOptionKind::RejectAlways),
        ]);
        let (decision, selected) = denial_choice(&mixed);
        assert_eq!(decision, PermissionDecision::RejectedAlways);
        assert_eq!(selected, Some(PermissionOptionId::new("always")));

        let once_only = options(&[
            ("allow", PermissionOptionKind::AllowOnce),
            ("once", PermissionOptionKind::RejectOnce),
        ]);
        let (decision, selected) = denial_choice(&once_only);
        assert_eq!(decision, PermissionDecision::RejectedOnce);
        assert_eq!(selected, Some(PermissionOptionId::new("once")));
    }

    #[test]
    fn text_is_capped_on_char_boundaries_and_overflow_wins_over_stop_reason() {
        let mut collector = RunCollector::new();
        collector.set_session("sess-1");
        collector.on_notification(&chunk(&"é".repeat(MAX_ACP_OUTPUT_CHARS - 2)));
        assert!(!collector.output_overflow);
        collector.on_notification(&chunk("ééé"));
        assert!(collector.output_overflow);
        collector.stop_reason = Some(StopReason::Refusal);
        assert_eq!(
            collector.classify().unwrap_err(),
            AcpError::OutputTooLarge {
                limit: MAX_ACP_OUTPUT_CHARS
            }
        );
    }

    #[test]
    fn classify_trims_and_maps_no_reply_and_stop_reasons() {
        let mut collector = RunCollector::new();
        collector.set_session("sess-1");
        collector.on_notification(&chunk("  Hello there \n"));
        collector.stop_reason = Some(StopReason::EndTurn);
        let output = collector.classify().unwrap();
        assert_eq!(output.draft, AcpDraftText::Reply("Hello there".to_string()));
        assert_eq!(output.stop_reason, AcpStopReason::EndTurn);

        for sentinel in ["NO_REPLY", " no_reply \n"] {
            let mut collector = RunCollector::new();
            collector.set_session("sess-1");
            collector.on_notification(&chunk(sentinel));
            collector.stop_reason = Some(StopReason::EndTurn);
            assert_eq!(collector.classify().unwrap().draft, AcpDraftText::NoReply);
        }

        let mut empty = RunCollector::new();
        empty.set_session("sess-1");
        empty.stop_reason = Some(StopReason::EndTurn);
        assert_eq!(empty.classify().unwrap().draft, AcpDraftText::NoReply);

        let mut refusal = RunCollector::new();
        refusal.set_session("sess-1");
        refusal.on_notification(&chunk("partial"));
        refusal.stop_reason = Some(StopReason::Refusal);
        let output = refusal.classify().unwrap();
        assert_eq!(output.draft, AcpDraftText::NoReply);
        assert_eq!(output.stop_reason, AcpStopReason::Refusal);

        for (stop, label) in [
            (StopReason::MaxTokens, "max_tokens"),
            (StopReason::MaxTurnRequests, "max_turn_requests"),
            (StopReason::Cancelled, "cancelled"),
        ] {
            let mut collector = RunCollector::new();
            collector.set_session("sess-1");
            collector.stop_reason = Some(stop);
            assert_eq!(
                collector.classify().unwrap_err(),
                AcpError::UnexpectedStop(label.to_string())
            );
        }

        let missing = RunCollector::new();
        assert!(matches!(missing.classify(), Err(AcpError::Protocol(_))));
    }

    #[test]
    fn notifications_are_scoped_to_the_created_session() {
        let mut collector = RunCollector::new();
        collector.set_session("sess-1");
        collector.on_notification(&SessionNotification::new(
            SessionId::new("other-session"),
            SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(
                TextContent::new("from another session"),
            ))),
        ));
        collector.on_notification(&chunk("from ours"));
        collector.stop_reason = Some(StopReason::EndTurn);
        assert_eq!(
            collector.classify().unwrap().draft,
            AcpDraftText::Reply("from ours".to_string())
        );

        // Before the session id is known, notifications are ignored.
        let mut unknown = RunCollector::new();
        unknown.on_notification(&chunk("too early"));
        unknown.stop_reason = Some(StopReason::EndTurn);
        assert_eq!(unknown.classify().unwrap().draft, AcpDraftText::NoReply);
    }

    #[test]
    fn tool_calls_and_denials_are_bounded_and_sanitized() {
        let mut collector = RunCollector::new();
        collector.set_session("sess-1");
        let long_id = "t".repeat(500);
        collector.on_notification(&session_notification(SessionUpdate::ToolCall(
            ToolCall::new(ToolCallId::new(long_id.as_str()), "Run a shell command")
                .kind(ToolKind::Execute),
        )));
        // Same id again (update) does not double count; metadata is filled in.
        collector.on_notification(&session_notification(SessionUpdate::ToolCallUpdate(
            ToolCallUpdate::new(
                ToolCallId::new(long_id.as_str()),
                ToolCallUpdateFields::new().title("Updated title"),
            ),
        )));
        assert_eq!(collector.tool_calls(), 1);
        let cached_key = sanitize_text(&long_id, MAX_TOOL_CALL_ID_CHARS);
        assert!(collector.tool_meta.contains_key(&cached_key));

        // Many distinct ids are capped at 256.
        for i in 0..(MAX_ACP_TOOL_CALL_IDS + 20) {
            collector.on_notification(&session_notification(SessionUpdate::ToolCall(
                ToolCall::new(ToolCallId::new(format!("id-{i}")), "tool"),
            )));
        }
        assert_eq!(collector.tool_calls(), MAX_ACP_TOOL_CALL_IDS as u32);

        // Permission request without title falls back to the cached tool metadata.
        let request = RequestPermissionRequest::new(
            SessionId::new("sess-1"),
            ToolCallUpdate::new(
                ToolCallId::new(long_id.as_str()),
                ToolCallUpdateFields::new(),
            ),
            options(&[("deny", PermissionOptionKind::RejectOnce)]),
        );
        let response = collector.answer_permission(&request);
        assert!(matches!(
            response.outcome,
            RequestPermissionOutcome::Selected(_)
        ));
        assert_eq!(collector.permission_denials.len(), 1);
        assert_eq!(
            collector.permission_denials[0].title.as_deref(),
            Some("Updated title")
        );
        assert_eq!(
            collector.permission_denials[0].kind.as_deref(),
            Some("execute")
        );

        // Denial records are capped at 64 while the total count keeps growing; titles
        // are sanitized and truncated.
        for i in 0..(MAX_ACP_PERMISSION_EVENTS + 10) {
            let request = RequestPermissionRequest::new(
                SessionId::new("sess-1"),
                ToolCallUpdate::new(
                    ToolCallId::new(format!("p-{i}")),
                    ToolCallUpdateFields::new().title("bad\u{001b}[31m\r\n\u{202e}title"),
                ),
                options(&[]),
            );
            let response = collector.answer_permission(&request);
            assert_eq!(response.outcome, RequestPermissionOutcome::Cancelled);
        }
        assert_eq!(
            collector.permission_denials.len(),
            MAX_ACP_PERMISSION_EVENTS
        );
        assert_eq!(
            collector.permission_denied_count as usize,
            MAX_ACP_PERMISSION_EVENTS + 10 + 1
        );
        let title = collector.permission_denials[0].title.as_deref().unwrap();
        assert!(!title.chars().any(char::is_control));
        assert!(!title.contains('\u{202e}'));
        assert_eq!(
            collector.permission_denials.last().unwrap().decision,
            PermissionDecision::Cancelled
        );
    }

    #[test]
    fn agent_info_is_sanitized_and_truncated() {
        let info = Implementation::new("mock\u{001b}agent", " 1.\n0 ")
            .title(format!("{}\u{202e}", "T".repeat(200)));
        let sanitized = sanitize_agent_info(&info);
        assert_eq!(sanitized.name, "mock?agent");
        assert_eq!(sanitized.version, "1.?0");
        let title = sanitized.title.unwrap();
        assert!(!title.chars().any(char::is_control));
        assert!(!title.contains('\u{202e}'));
        assert!(title.chars().count() <= MAX_AGENT_INFO_CHARS);
    }
}
