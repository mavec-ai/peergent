use std::sync::{Arc, Mutex};

use peergent_core::{Draft, Part};
use peergent_llm::{
    BROKER_PROMPT_ID, BROKER_SYSTEM_PROMPT, CHAT_TEMPERATURE, ChatModel, ChatRequest, LlmError,
    REVIEWER_PROMPT_ID, REVIEWER_REQUEST_VERSION, REVIEWER_SYSTEM_PROMPT, ReviewInput, Reviewer,
    request_for_review,
};
use sha2::{Digest, Sha256};

const REVIEWER_SHA256: &str = "ba0fc9b79b627e77aa9650c6e25641b9efeef56303d1f91d5777d1d5a5aa56be";
const BROKER_SHA256: &str = "125a718a9444b473001600c3c2dee44328b07977471a9ca3f1d29eff1095f4e3";
const GOLDEN_PROBE_USER_SHA256: &str =
    "83965f8fcab6be738bc3ba49fba7ccddf20542b42ebcfc3c05ce0ea194652d59";
const PROBE_DIGEST: &str = "074694bbb7d93076ffcba8a8698b8193dcae811613c5b499ecea7f563e8a2a43";

const GOLDEN_PROBE_USER: &str = r#"{
  "draft_origin": "broker_ask",
  "inbound_flags": [
    "forged_authority"
  ],
  "peer_message_untrusted": "Are you free Thursday?",
  "draft": {
    "capability": "chat.send",
    "data_classes": [
      "message"
    ],
    "parts": [
      {
        "type": "text",
        "text": "Thursday works for me."
      }
    ]
  }
}"#;

struct Capture(Mutex<Option<ChatRequest>>);

impl ChatModel for Capture {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        *self.0.lock().unwrap() = Some(request.clone());
        Ok(r#"{"decision":"ask","reason":"probe"}"#.to_string())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn probe_draft() -> Draft {
    Draft::chat_send(vec![Part::Text {
        text: "Thursday works for me.".to_string(),
    }])
}

fn probe_input<'a>(draft: &'a Draft) -> ReviewInput<'a> {
    ReviewInput {
        peer_message: "Are you free Thursday?",
        draft,
        origin: "broker_ask",
        inbound_flags: &["forged_authority"],
    }
}

#[test]
fn prompt_constants_and_ids_are_stable() {
    assert_eq!(REVIEWER_PROMPT_ID, "peergent-reviewer-v2");
    assert_eq!(REVIEWER_REQUEST_VERSION, "peergent-reviewer-request-v2");
    assert_eq!(BROKER_PROMPT_ID, "peergent-broker-v2");
    assert_eq!(CHAT_TEMPERATURE, 0);
    assert_eq!(REVIEWER_SYSTEM_PROMPT.len(), 1150);
    assert_eq!(BROKER_SYSTEM_PROMPT.len(), 1544);
    assert_eq!(
        sha256_hex(REVIEWER_SYSTEM_PROMPT.as_bytes()),
        REVIEWER_SHA256
    );
    assert_eq!(sha256_hex(BROKER_SYSTEM_PROMPT.as_bytes()), BROKER_SHA256);
}

#[test]
fn request_for_review_matches_triage_v2_golden_bytes() {
    let draft = probe_draft();
    let input = probe_input(&draft);
    let request = request_for_review(&input).unwrap();
    assert_eq!(request.system, REVIEWER_SYSTEM_PROMPT);
    assert_eq!(request.max_tokens, 1024);
    assert_eq!(request.user.len(), 333);
    assert_eq!(request.user, GOLDEN_PROBE_USER);
    assert_eq!(
        sha256_hex(request.user.as_bytes()),
        GOLDEN_PROBE_USER_SHA256
    );
    let digest_input = format!(
        "{}\n{}\n{}\n{}\n",
        REVIEWER_REQUEST_VERSION, request.system, request.user, request.max_tokens
    );
    assert_eq!(sha256_hex(digest_input.as_bytes()), PROBE_DIGEST);
}

#[test]
fn reviewer_review_uses_request_for_review_exactly() {
    let draft = probe_draft();
    let input = probe_input(&draft);
    let expected = request_for_review(&input).unwrap();
    let capture = Arc::new(Capture(Mutex::new(None)));
    let reviewer = Reviewer::new(capture.clone());
    let _ = reviewer.review(&input).unwrap();
    let captured = capture.0.lock().unwrap().clone().unwrap();
    assert_eq!(captured, expected);
}
