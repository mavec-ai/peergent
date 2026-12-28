use std::fs;
use std::path::Path;
use std::process::Command;

use peergent_adapters::{Agent, templates};

fn assert_sh_syntax(name: &str, content: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    let out = Command::new("sh").arg("-n").arg(&path).output().unwrap();
    assert!(
        out.status.success(),
        "sh -n failed for {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn shell_and_js_quoting_round_trip_tricky_paths() {
    assert_eq!(templates::shell_quote("plain"), "'plain'");
    assert_eq!(templates::shell_quote("a b'c"), "'a b'\\''c'");
    assert_eq!(templates::shell_quote("line1\nline2"), "'line1\nline2'");
    assert_eq!(templates::shell_quote("$HOME `cmd` \\"), "'$HOME `cmd` \\'");

    let tricky = "dir with space/'quote'/\"double\"/back\\slash/${not_a_var}/line\nbreak";
    let literal = templates::js_string_literal(tricky);
    assert!(literal.starts_with('"') && literal.ends_with('"'));
    assert!(!literal.contains('\n'));
    assert!(literal.contains("\\\""));
    assert!(literal.contains("\\\\"));
    let decoded: String = serde_json::from_str(&literal).unwrap();
    assert_eq!(decoded, tricky);
}

#[test]
fn wrappers_are_safe_and_secret_free_for_every_agent() {
    let binary = Path::new("/opt/peergent bin/pe'ergent");
    let data = Path::new("/home/a b/.peergent/data");
    let quoted_bin = templates::shell_quote(binary.to_str().unwrap());
    let quoted_data = templates::shell_quote(data.to_str().unwrap());

    for agent in Agent::ALL_INSTALLABLE {
        let wrapper = templates::mcp_wrapper_script(agent, binary, data);
        assert!(wrapper.contains("#!/bin/sh"));
        assert!(wrapper.contains("set -eu"));
        assert!(wrapper.contains("security find-generic-password -s peergent -w"));
        assert!(wrapper.contains("secret-tool lookup service peergent"));
        assert!(wrapper.contains(&format!("exec {quoted_bin} --data-dir {quoted_data} mcp")));
        assert!(!wrapper.contains("PEERGENT_PASSPHRASE=secret"));
        assert!(wrapper.contains(&format!("peergent setup {}", agent.cli_name())));

        let hook = templates::hook_launcher_script(agent, binary, data);
        assert!(hook.contains("#!/bin/sh"));
        assert!(hook.contains("unset PEERGENT_PASSPHRASE\n"));
        assert!(!hook.contains("set -e"));
        assert!(!hook.contains("set -u"));
        assert!(hook.contains(&format!("BIN={quoted_bin}")));
        assert!(hook.contains(&format!("DATA={quoted_data}")));
        assert!(hook.contains("[ -x \"$BIN\" ] || exit 0"));
        assert!(hook.contains(&format!("--agent '{}'", agent.cli_name())));
        assert!(hook.contains("--event \"${1:-}\""));
        assert!(hook.contains("|| exit 0"));
        assert!(hook.contains("exit 0"));
        assert!(!hook.contains("security"));
        assert!(!hook.contains("secret-tool"));

        assert_sh_syntax("mcp-wrapper.sh", &wrapper);
        assert_sh_syntax("hook.sh", &hook);
    }
}

#[test]
fn hook_launcher_with_newline_path_parses_and_stays_quoted() {
    let binary = Path::new("/tmp/bin\nsecond'line");
    let data = Path::new("/tmp/data\nsecond");
    let hook = templates::hook_launcher_script(Agent::ClaudeCode, binary, data);
    assert_sh_syntax("hook.sh", &hook);
    let wrapper = templates::mcp_wrapper_script(Agent::ClaudeCode, binary, data);
    assert_sh_syntax("mcp-wrapper.sh", &wrapper);
}

#[test]
fn opencode_plugin_js_is_self_contained_and_safe() {
    let binary = "/opt/peergent bin/pe'ergent/${x}\"q\"\\";
    let data = "/home/user/.peergent\nline";
    let js = templates::opencode_plugin_js(Path::new(binary), Path::new(data));

    assert!(js.contains("id: \"peergent\""));
    assert!(js.contains("async setup(ctx)"));
    assert!(js.contains("await ctx.mcp.transform"));
    assert!(js.contains("enabled: true"));
    assert!(!js.contains("disabled"));
    assert!(js.contains("execFile"));
    assert!(js.contains("timeout: HOOK_TIMEOUT_MS"));
    assert!(js.contains("const HOOK_TIMEOUT_MS = 2000;"));
    assert!(js.contains("64 * 1024"));
    assert!(js.contains("delete env.PEERGENT_PASSPHRASE"));
    assert!(js.contains("const CACHE_MS = 5000;"));
    assert!(js.contains("const MAX_SESSIONS = 64;"));
    assert!(js.contains("const SESSION_TTL_MS = 30 * 60 * 1000;"));
    assert!(js.contains("const MAX_CONTEXT = 2000;"));
    assert!(js.contains("Date.now()"));
    assert!(js.contains("\"session.idle\""));
    assert!(js.contains("type: [\"session.idle\"]") || js.contains("types: [\"session.idle\"]"));
    assert!(js.contains("AbortController"));
    assert!(js.contains(".catch(() => {})"));
    assert!(js.contains("controller.abort()"));
    assert!(js.contains("hookSpecificOutput"));
    assert!(js.contains("additionalContext"));
    assert!(js.contains("systemMessage"));
    assert!(js.contains("peergent-pending-${sessionId}"));
    assert!(js.contains("event?.properties?.sessionID"));
    assert!(js.contains("fileURLToPath(new URL(\"./mcp-wrapper.sh\", import.meta.url))"));
    assert!(js.contains(&templates::js_string_literal(binary)));
    assert!(js.contains(&templates::js_string_literal(data)));

    // Only Node built-ins may appear in imports; no network or package imports.
    let imports: Vec<&str> = js
        .lines()
        .filter(|line| line.trim_start().starts_with("import "))
        .collect();
    assert!(!imports.is_empty());
    for line in &imports {
        assert!(
            line.contains("\"node:child_process\"") || line.contains("\"node:url\""),
            "unexpected import: {line}"
        );
    }
    assert!(!js.contains("require("));
    assert!(!js.contains("fetch("));
    assert!(!js.contains("http://"));
    assert!(!js.contains("https://"));
    assert!(!js.contains("PEERGENT_PASSPHRASE="));
}

#[test]
fn gemini_manifest_and_hooks_use_extension_variables() {
    let manifest = templates::gemini_manifest("9.9.9-test");
    let parsed: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(parsed["name"], "peergent");
    assert_eq!(parsed["version"], "9.9.9-test");
    assert!(parsed["description"].as_str().unwrap().contains("Peergent"));
    assert_eq!(
        parsed["mcpServers"]["peergent"]["command"],
        "${extensionPath}${/}mcp-wrapper.sh"
    );
    assert_eq!(
        parsed["mcpServers"]["peergent"]["args"],
        serde_json::json!([])
    );
    assert!(parsed.get("settings").is_none());

    let hooks = templates::gemini_hooks_json();
    let parsed: serde_json::Value = serde_json::from_str(&hooks).unwrap();
    let events = parsed["hooks"].as_object().unwrap();
    assert_eq!(events.len(), 4);
    for (event, context) in [
        ("SessionStart", true),
        ("BeforeAgent", true),
        ("AfterAgent", false),
        ("Notification", false),
    ] {
        let groups = events[event].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        let handler = &groups[0]["hooks"][0];
        assert_eq!(handler["type"], "command");
        assert_eq!(handler["name"], format!("peergent-{event}"));
        assert_eq!(
            handler["command"],
            format!("\"${{extensionPath}}${{/}}hook.sh\" {event} # peergent-adapter")
        );
        assert_eq!(handler["timeout"], 5000);
        let _ = context;
    }
    assert!(!hooks.contains("passphrase"));
}

#[test]
fn print_snippets_cover_all_agents() {
    let expectations: [(Agent, &[&str]); 5] = [
        (
            Agent::Opencode,
            &["\"mcp\"", "\"type\": \"local\"", "opencode"],
        ),
        (
            Agent::ClaudeCode,
            &["mcpServers", "claude mcp add peergent"],
        ),
        (
            Agent::Codex,
            &["[mcp_servers.peergent]", "args = [\"mcp\"]"],
        ),
        (Agent::Gemini, &["mcpServers", ".gemini/settings.json"]),
        (Agent::GenericMcp, &["peergent_status", "generic MCP"]),
    ];
    for (agent, needles) in expectations {
        let snippet = templates::print_snippet(agent);
        for needle in needles {
            assert!(
                snippet.to_lowercase().contains(&needle.to_lowercase()),
                "snippet for {} missing {needle}",
                agent.cli_name()
            );
        }
        assert!(!snippet.trim().is_empty());
    }
}
