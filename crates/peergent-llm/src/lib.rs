#![forbid(unsafe_code)]
//! OpenAI-compatible model client, strict reviewer, and mediated broker agent.
//!
//! Every model call goes through the [`ChatModel`] trait so the daemon can be
//! tested deterministically and so errors always propagate (callers fail closed
//! to a human approval hold).

pub mod broker;
pub mod client;
pub mod error;
pub mod reviewer;

pub use broker::{
    BROKER_PROMPT_ID, BROKER_SYSTEM_PROMPT, BrokerAgent, BrokerInput, BrokerOutput, BrokerProposal,
    BrokerQuickReply, DEFAULT_BROKER_MAX_TOKENS, FreeBusyProvider, FreeBusySlot,
    MAX_BROKER_QUICK_REPLY_PROMPT_CHARS, render_quick_replies_json,
};
pub use client::{
    CHAT_TEMPERATURE, ChatModel, ChatRequest, ChatTimeouts, OpenAiCompatClient,
    validate_extra_headers,
};
pub use error::LlmError;
pub use reviewer::{
    DEFAULT_REVIEWER_MAX_TOKENS, REVIEWER_PROMPT_ID, REVIEWER_REQUEST_VERSION,
    REVIEWER_SYSTEM_PROMPT, ReviewInput, Reviewer, request_for_review,
    request_for_review_with_max_tokens,
};
