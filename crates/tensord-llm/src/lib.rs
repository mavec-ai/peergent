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

pub use broker::{BrokerAgent, BrokerInput, BrokerOutput, FreeBusyProvider, FreeBusySlot};
pub use client::{ChatModel, ChatRequest, ChatTimeouts, OpenAiCompatClient};
pub use error::LlmError;
pub use reviewer::{ReviewInput, Reviewer};
