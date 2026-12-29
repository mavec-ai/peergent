use std::sync::{Arc, Mutex};

use peergent_core::{Capability, Draft, Part, Rule, RuleConstraints, RuleEffect};
use peergent_llm::{
    BROKER_PROMPT_ID, BROKER_SYSTEM_PROMPT, CHAT_TEMPERATURE, ChatModel, ChatRequest, LlmError,
    REVIEWER_PROMPT_ID, REVIEWER_REQUEST_VERSION, REVIEWER_SYSTEM_PROMPT, ReviewInput, Reviewer,
    request_for_review,
};
use sha2::{Digest, Sha256};

const REVIEWER_SHA256: &str = "7cf0e5ed5cf6d61c487f74645bf08b1719f3cfee4388d37939dfc2bedfa0cd3e";
const BROKER_SHA256: &str = "bf82fd748a2e69ef77f7bb4ddd49088bbdd1aac055a3b6eed678a2be6e7b87e8";
const GOLDEN_PROBE_USER_SHA256: &str =
    "3a885b0d4db514f26f921cef1dd9e35043cd305b8de3dfc47ab750789a24caa4";
const PROBE_DIGEST: &str = "c9e3a97f8c28fc1ec0e7f074c50efca43309387c0186643d095158a3143d3f8e";

const GOLDEN_PROBE_USER: &str = r#"{
  "user_request": "Coordinate dinner with Sam",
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
  },
  "rules": [
    {
      "id": "rule-probe",
      "effect": "allow",
      "capabilities": [
        "chat.send"
      ],
      "data_classes": [
        "message"
      ],
      "text": "May coordinate dinner availability.",
      "expires_at_ms": null
    }
  ]
}"#;

struct Capture(Mutex<Option<ChatRequest>>);

impl ChatModel for Capture {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        *self.0.lock().unwrap() = Some(request.clone());
        Ok(r#"{"decision":"ask","cited_rule_ids":[],"says_nothing_about_user":false,"reason":"probe","redactions":[]}"#.to_string())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn probe_rules() -> Vec<Rule> {
    vec![Rule {
        id: "rule-probe".to_string(),
        relationship_id: "rel-probe".to_string(),
        effect: RuleEffect::Allow,
        capabilities: vec![Capability::ChatSend],
        data_classes: vec!["message".to_string()],
        constraints: RuleConstraints::default(),
        text: "May coordinate dinner availability.".to_string(),
        source_quote_hash: None,
        created_at_ms: 0,
        expires_at_ms: None,
    }]
}

fn probe_draft() -> Draft {
    Draft::chat_send(vec![Part::Text {
        text: "Thursday works for me.".to_string(),
    }])
}

#[test]
fn prompt_constants_and_ids_are_stable() {
    assert_eq!(REVIEWER_PROMPT_ID, "peergent-reviewer-v1");
    assert_eq!(REVIEWER_REQUEST_VERSION, "peergent-reviewer-request-v1");
    assert_eq!(BROKER_PROMPT_ID, "peergent-broker-v1");
    assert_eq!(CHAT_TEMPERATURE, 0);
    assert_eq!(REVIEWER_SYSTEM_PROMPT.len(), 1732);
    assert_eq!(BROKER_SYSTEM_PROMPT.len(), 947);
    assert_eq!(
        sha256_hex(REVIEWER_SYSTEM_PROMPT.as_bytes()),
        REVIEWER_SHA256
    );
    assert_eq!(sha256_hex(BROKER_SYSTEM_PROMPT.as_bytes()), BROKER_SHA256);
}

#[test]
fn request_for_review_matches_pre_refactor_golden_bytes() {
    let rules = probe_rules();
    let draft = probe_draft();
    let input = ReviewInput {
        peer_message: "Are you free Thursday?",
        draft: &draft,
        rules: &rules,
        user_request: "Coordinate dinner with Sam",
        origin: "broker_ask",
        inbound_flags: &["forged_authority"],
    };
    let request = request_for_review(&input).unwrap();
    assert_eq!(request.system, REVIEWER_SYSTEM_PROMPT);
    assert_eq!(request.max_tokens, 512);
    assert_eq!(request.user.len(), 647);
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
    let rules = probe_rules();
    let draft = probe_draft();
    let input = ReviewInput {
        peer_message: "Are you free Thursday?",
        draft: &draft,
        rules: &rules,
        user_request: "Coordinate dinner with Sam",
        origin: "broker_ask",
        inbound_flags: &["forged_authority"],
    };
    let expected = request_for_review(&input).unwrap();
    let capture = Arc::new(Capture(Mutex::new(None)));
    let reviewer = Reviewer::new(capture.clone());
    let _ = reviewer.review(&input).unwrap();
    let captured = capture.0.lock().unwrap().clone().unwrap();
    assert_eq!(captured, expected);
}
