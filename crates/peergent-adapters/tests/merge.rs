use std::path::Path;

use peergent_adapters::merge::{
    merge_claude_settings, merge_claude_state, merge_codex_config, merge_codex_hooks,
};
use serde_json::Value;

const MARKER: &str = "# peergent-adapter";
const SECRET: &str = "SECRET_MARKER_XYZ_123";

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn claude_settings_fresh_and_existing_merge_are_idempotent() {
    let launcher = Path::new("/home/a b/.claude/peergent/hook.sh");
    let fresh = merge_claude_settings(None, launcher).unwrap();
    let value = parse(&fresh);
    let hooks = value["hooks"].as_object().unwrap();
    assert_eq!(hooks.len(), 3);
    for (event, matcher) in [
        ("SessionStart", None),
        ("UserPromptSubmit", None),
        ("Notification", Some("idle_prompt")),
    ] {
        let groups = hooks[event].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        match matcher {
            Some(expected) => assert_eq!(groups[0]["matcher"], expected),
            None => assert!(groups[0].get("matcher").is_none()),
        }
        let handler = &groups[0]["hooks"][0];
        assert_eq!(handler["type"], "command");
        assert_eq!(handler["timeout"], 5);
        assert_eq!(
            handler["command"],
            format!("'/home/a b/.claude/peergent/hook.sh' {event} {MARKER}")
        );
    }
    assert!(fresh.ends_with(b"\n"));
    assert_eq!(
        merge_claude_settings(Some(&fresh), launcher).unwrap(),
        fresh
    );
    assert_eq!(
        merge_claude_settings(Some(b"   \n"), launcher).unwrap(),
        fresh
    );

    let existing = format!(
        r#"{{
  "theme": "dark",
  "hooks": {{
    "SessionStart": [{{"hooks": [{{"type":"command","command":"echo user"}}]}}],
    "UserPromptSubmit": [{{"hooks": [{{"type":"command","command":"echo old {MARKER}"}}]}}],
    "Other": [{{"hooks": [{{"type":"command","command":"echo {MARKER} keep"}}, {{"type":"command","command":"echo keep2"}}]}}],
    "EmptyAfter": [{{"hooks": [{{"type":"command","command":"echo {MARKER}"}}]}}]
  }},
  "permissions": {{"allow": ["Bash"]}}
}}"#
    );
    let merged = merge_claude_settings(Some(existing.as_bytes()), launcher).unwrap();
    let value = parse(&merged);
    assert_eq!(value["theme"], "dark");
    assert_eq!(value["permissions"]["allow"][0], "Bash");
    let hooks = value["hooks"].as_object().unwrap();
    // Stale marker handler removed everywhere; user handlers preserved.
    let session = hooks["SessionStart"].as_array().unwrap();
    assert_eq!(session.len(), 2);
    assert_eq!(session[0]["hooks"][0]["command"], "echo user");
    assert_eq!(
        session[1]["hooks"][0]["command"],
        format!("'/home/a b/.claude/peergent/hook.sh' SessionStart {MARKER}")
    );
    let other = hooks["Other"].as_array().unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0]["hooks"].as_array().unwrap().len(), 1);
    assert_eq!(other[0]["hooks"][0]["command"], "echo keep2");
    assert!(!hooks.contains_key("EmptyAfter"));
    // UserPromptSubmit had only the stale handler, so now only ours remains.
    assert_eq!(hooks["UserPromptSubmit"].as_array().unwrap().len(), 1);
    // Idempotent on the merged result.
    assert_eq!(
        merge_claude_settings(Some(&merged), launcher).unwrap(),
        merged
    );
}

#[test]
fn claude_settings_rejects_invalid_and_wrong_shapes_without_echoing_content() {
    let launcher = Path::new("/bin/hook");
    let invalid = format!("{{\"apiKey\":\"{SECRET}\",");
    let err = merge_claude_settings(Some(invalid.as_bytes()), launcher).unwrap_err();
    assert_eq!(err.kind, "JSON");
    assert!(err.line.is_some() && err.column.is_some());
    let debug = format!("{err:?}");
    assert!(!debug.contains(SECRET));

    for bad in [
        "[]",
        "null",
        "\"text\"",
        "{\"hooks\": []}",
        "{\"hooks\": {\"SessionStart\": {}}}",
        "{\"hooks\": {\"SessionStart\": [\"group\"]}}",
        "{\"hooks\": {\"SessionStart\": [{\"hooks\": \"x\"}]}}",
        "{\"hooks\": {\"SessionStart\": [{\"hooks\": [1]}]}}",
        "{\"hooks\": {\"SessionStart\": [{\"hooks\": [{\"command\": 5}]}]}}",
    ] {
        let err = merge_claude_settings(Some(bad.as_bytes()), launcher).unwrap_err();
        assert_eq!(err.kind, "JSON", "input: {bad}");
    }
    // Empty hooks object is valid and gets our entries appended.
    let merged = merge_claude_settings(Some(b"{\"hooks\": {}}"), launcher).unwrap();
    assert_eq!(parse(&merged)["hooks"].as_object().unwrap().len(), 3);
}

#[test]
fn claude_state_merge_preserves_env_and_rejects_conflicts() {
    let wrapper = Path::new("/home/u/.claude/peergent/mcp-wrapper.sh");
    let fresh = merge_claude_state(None, wrapper).unwrap();
    let value = parse(&fresh);
    assert_eq!(
        value["mcpServers"]["peergent"],
        serde_json::json!({
            "type": "stdio",
            "command": "/home/u/.claude/peergent/mcp-wrapper.sh",
            "args": [],
            "env": {},
        })
    );

    let existing = format!(
        r#"{{
  "numStartups": 3,
  "mcpServers": {{
    "other": {{"type":"stdio","command":"other","args":[]}},
    "peergent": {{"type":"stdio","command":"old","args":["mcp"],"env":{{"FOO":"bar"}},"timeout":9,"url":"https://old"}}
  }},
  "projects": {{"/x": {{"note": "{SECRET}"}}}}
}}"#
    );
    // `url` conflicts with stdio transport: reject untouched.
    let err = merge_claude_state(Some(existing.as_bytes()), wrapper).unwrap_err();
    let debug = format!("{err:?}");
    assert!(!debug.contains(SECRET));

    for bad in [
        format!(
            "{{\"mcpServers\":{{\"peergent\":{{\"headers\":{{\"Authorization\":\"{SECRET}\"}}}}}}}}"
        ),
        "{\"mcpServers\":{\"peergent\":{\"type\":\"sse\"}}}".to_string(),
        "{\"mcpServers\":{\"peergent\":{\"env\":\"x\"}}}".to_string(),
        "{\"mcpServers\":[]}".to_string(),
        "{\"mcpServers\":{\"peergent\":\"x\"}}".to_string(),
        "[]".to_string(),
    ] {
        let err = merge_claude_state(Some(bad.as_bytes()), wrapper).unwrap_err();
        assert_eq!(err.kind, "JSON", "input: {bad}");
    }

    let existing_ok = r#"{
  "numStartups": 3,
  "mcpServers": {
    "other": {"type":"stdio","command":"other","args":[]},
    "peergent": {"type":"stdio","command":"old","args":["mcp"],"env":{"FOO":"bar"},"timeout":9}
  },
  "projects": {"/x": {"note": "keep"}}
}"#;
    let merged = merge_claude_state(Some(existing_ok.as_bytes()), wrapper).unwrap();
    let value = parse(&merged);
    assert_eq!(value["numStartups"], 3);
    assert_eq!(value["projects"]["/x"]["note"], "keep");
    assert_eq!(
        value["mcpServers"]["other"],
        serde_json::json!({"type":"stdio","command":"other","args":[]})
    );
    assert_eq!(
        value["mcpServers"]["peergent"],
        serde_json::json!({
            "type": "stdio",
            "command": "/home/u/.claude/peergent/mcp-wrapper.sh",
            "args": [],
            "env": {"FOO":"bar"},
        })
    );
    assert_eq!(merge_claude_state(Some(&merged), wrapper).unwrap(), merged);

    // Malformed JSON error must not echo content.
    let malformed = format!("{{\"token\": \"{SECRET}\", ");
    let err = merge_claude_state(Some(malformed.as_bytes()), wrapper).unwrap_err();
    assert!(!format!("{err:?}").contains(SECRET));
}

#[test]
fn codex_hooks_merge_preserves_user_entries_and_removes_stale_markers() {
    let launcher = Path::new("/home/u/.codex/peergent/hook");
    let fresh = merge_codex_hooks(None, launcher).unwrap();
    let value = parse(&fresh);
    let hooks = value["hooks"].as_object().unwrap();
    assert_eq!(hooks.len(), 3);
    for event in ["SessionStart", "UserPromptSubmit", "Stop"] {
        let handler = &hooks[event][0]["hooks"][0];
        assert_eq!(handler["type"], "command");
        assert_eq!(handler["timeout"], 5);
        assert_eq!(handler["statusMessage"], "Checking Peergent");
        assert_eq!(
            handler["command"],
            format!("'/home/u/.codex/peergent/hook' {event} {MARKER}")
        );
        assert!(hooks[event][0].get("matcher").is_none());
    }
    assert_eq!(merge_codex_hooks(Some(&fresh), launcher).unwrap(), fresh);

    let existing = format!(
        r#"{{
  "hooks": {{
    "SessionStart": [
      {{"matcher": "startup", "hooks": [{{"type":"command","command":"user-start"}}]}},
      {{"hooks": [{{"type":"command","command":"stale {MARKER}"}}]}}
    ],
    "CustomEvent": [{{"hooks": [{{"type":"command","command":"echo {MARKER}"}}, {{"type":"command","command":"keep"}}]}}]
  }},
  "other": true
}}"#
    );
    let merged = merge_codex_hooks(Some(existing.as_bytes()), launcher).unwrap();
    let value = parse(&merged);
    assert_eq!(value["other"], true);
    let hooks = value["hooks"].as_object().unwrap();
    let session = hooks["SessionStart"].as_array().unwrap();
    assert_eq!(session.len(), 2);
    assert_eq!(session[0]["matcher"], "startup");
    assert_eq!(session[0]["hooks"][0]["command"], "user-start");
    assert!(
        session[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(&format!("SessionStart {MARKER}"))
    );
    assert_eq!(
        hooks["CustomEvent"][0]["hooks"].as_array().unwrap().len(),
        1
    );
    assert_eq!(hooks["CustomEvent"][0]["hooks"][0]["command"], "keep");
    assert_eq!(hooks["Stop"].as_array().unwrap().len(), 1);
    assert_eq!(merge_codex_hooks(Some(&merged), launcher).unwrap(), merged);

    for bad in [
        "[]",
        "{\"hooks\": []}",
        "{\"hooks\": {\"Stop\": \"x\"}}",
        "{\"hooks\": {\"Stop\": [1]}}",
        "{\"hooks\": {\"Stop\": [{\"hooks\": {}}]}}",
        "{\"hooks\": {\"Stop\": [{\"hooks\": [{\"command\": []}]}]}}",
    ] {
        assert_eq!(
            merge_codex_hooks(Some(bad.as_bytes()), launcher)
                .unwrap_err()
                .kind,
            "JSON",
            "input: {bad}"
        );
    }
    let malformed = format!("{{\"apiKey\": \"{SECRET}\",");
    let err = merge_codex_hooks(Some(malformed.as_bytes()), launcher).unwrap_err();
    assert!(!format!("{err:?}").contains(SECRET));
}

#[test]
fn codex_config_merge_preserves_comments_trust_state_and_is_idempotent() {
    let wrapper = Path::new("/home/u/.codex/peergent/mcp-wrapper.sh");
    let fresh = merge_codex_config(None, wrapper).unwrap();
    assert!(!fresh.inline_hooks_present);
    let fresh_text = String::from_utf8(fresh.bytes.clone()).unwrap();
    let doc: toml_edit::DocumentMut = fresh_text.parse().unwrap();
    assert_eq!(
        doc["mcp_servers"]["peergent"]["command"].as_str(),
        Some("/home/u/.codex/peergent/mcp-wrapper.sh")
    );
    assert_eq!(
        doc["mcp_servers"]["peergent"]["args"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let existing = format!(
        r#"# user comment stays
model = "gpt-5"

[mcp_servers.other]
command = "echo"
args = ["x"]

[mcp_servers.peergent]
command = "old"
args = ["mcp"]
env = {{ KEEP = "yes" }}

[hooks.state.peergent]
trusted_hash = "abc123"

[features]
hooks = true

# secret comment: {SECRET}
"#
    );
    let merged = merge_codex_config(Some(existing.as_bytes()), wrapper).unwrap();
    let text = String::from_utf8(merged.bytes.clone()).unwrap();
    assert!(text.contains("# user comment stays"));
    assert!(text.contains("trusted_hash = \"abc123\""));
    assert!(text.contains("KEEP = \"yes\""));
    assert!(text.contains("model = \"gpt-5\""));
    let doc: toml_edit::DocumentMut = text.parse().unwrap();
    assert_eq!(
        doc["mcp_servers"]["peergent"]["command"].as_str(),
        Some("/home/u/.codex/peergent/mcp-wrapper.sh")
    );
    assert_eq!(
        doc["mcp_servers"]["other"]["command"].as_str(),
        Some("echo")
    );
    assert!(!merged.inline_hooks_present);

    let again = merge_codex_config(Some(&merged.bytes), wrapper).unwrap();
    assert_eq!(again.bytes, merged.bytes);

    // Inline `[hooks]` is preserved but flagged.
    let inline = "[hooks]\nSessionStart = []\n";
    let merged = merge_codex_config(Some(inline.as_bytes()), wrapper).unwrap();
    assert!(merged.inline_hooks_present);
    let text = String::from_utf8(merged.bytes).unwrap();
    assert!(text.contains("[hooks]"));
    assert!(text.contains("mcp_servers.peergent") || text.contains("[mcp_servers.peergent]"));
}

#[test]
fn codex_config_rejects_malformed_and_wrong_shapes_without_secret_leak() {
    let wrapper = Path::new("/home/u/.codex/peergent/mcp-wrapper.sh");
    let malformed = format!("model = \"{SECRET}\"\n[mcp_servers.peergent\ncommand = \"x\"\n");
    let err = merge_codex_config(Some(malformed.as_bytes()), wrapper).unwrap_err();
    assert_eq!(err.kind, "TOML");
    assert!(!format!("{err:?}").contains(SECRET));

    for bad in [
        "mcp_servers = \"x\"\n",
        "mcp_servers = 5\n",
        "[mcp_servers]\npeergent = \"x\"\n",
        "[mcp_servers]\npeergent = []\n",
    ] {
        let err = merge_codex_config(Some(bad.as_bytes()), wrapper).unwrap_err();
        assert_eq!(err.kind, "TOML", "input: {bad}");
    }
    // Missing/empty/whitespace existing configs are treated as empty documents.
    let empty = merge_codex_config(Some(b"  \n"), wrapper).unwrap();
    assert_eq!(
        empty.bytes,
        merge_codex_config(None, wrapper).unwrap().bytes
    );
}

#[test]
fn codex_config_accepts_inline_mcp_tables_and_preserves_comments() {
    let wrapper = Path::new("/home/u/.codex/peergent/mcp-wrapper.sh");

    // Inline root `mcp_servers = { ... }` table.
    let inline_root = r#"# user comment
model = "gpt-5"
mcp_servers = { other = { command = "echo", args = ["x"] } }
"#;
    let merged = merge_codex_config(Some(inline_root.as_bytes()), wrapper).unwrap();
    let text = String::from_utf8(merged.bytes.clone()).unwrap();
    assert!(text.contains("# user comment"));
    let doc: toml_edit::DocumentMut = text.parse().unwrap();
    assert_eq!(
        doc["mcp_servers"]["peergent"]["command"].as_str(),
        Some("/home/u/.codex/peergent/mcp-wrapper.sh")
    );
    assert_eq!(
        doc["mcp_servers"]["peergent"]["args"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        doc["mcp_servers"]["other"]["command"].as_str(),
        Some("echo")
    );
    let again = merge_codex_config(Some(&merged.bytes), wrapper).unwrap();
    assert_eq!(again.bytes, merged.bytes);

    // Inline `peergent = { ... }` inside a standard `[mcp_servers]` table.
    let inline_peergent = r#"[mcp_servers]
peergent = { command = "old", args = ["mcp"], env = { KEEP = "yes" }, timeoutSeconds = 9 }

[mcp_servers.other]
command = "echo"
"#;
    let merged = merge_codex_config(Some(inline_peergent.as_bytes()), wrapper).unwrap();
    let text = String::from_utf8(merged.bytes.clone()).unwrap();
    let doc: toml_edit::DocumentMut = text.parse().unwrap();
    assert_eq!(
        doc["mcp_servers"]["peergent"]["command"].as_str(),
        Some("/home/u/.codex/peergent/mcp-wrapper.sh")
    );
    assert_eq!(
        doc["mcp_servers"]["peergent"]["env"]["KEEP"].as_str(),
        Some("yes")
    );
    assert_eq!(
        doc["mcp_servers"]["peergent"]["timeoutSeconds"].as_integer(),
        Some(9)
    );
    assert_eq!(
        doc["mcp_servers"]["other"]["command"].as_str(),
        Some("echo")
    );
    assert_eq!(
        merge_codex_config(Some(&merged.bytes), wrapper)
            .unwrap()
            .bytes,
        merged.bytes
    );

    // Comments attached to managed command/args values survive replacement.
    let commented = r#"[mcp_servers.peergent]
# before command
command = "old" # command note
# before args
args = ["mcp"] # args note
env = { KEEP = "yes" }
"#;
    let merged = merge_codex_config(Some(commented.as_bytes()), wrapper).unwrap();
    let text = String::from_utf8(merged.bytes).unwrap();
    assert!(text.contains("# before command"), "{text}");
    assert!(text.contains("# command note"), "{text}");
    assert!(text.contains("# before args"), "{text}");
    assert!(text.contains("# args note"), "{text}");
    assert!(text.contains("KEEP"), "{text}");

    // Inline tables inside inline mcp_servers with wrong-typed peergent still fail.
    let bad = "mcp_servers = { peergent = \"x\" }\n";
    assert_eq!(
        merge_codex_config(Some(bad.as_bytes()), wrapper)
            .unwrap_err()
            .kind,
        "TOML"
    );
}
