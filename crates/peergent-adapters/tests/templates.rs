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
        assert!(wrapper.contains("unset PEERGENT_CONNECTOR_PASSPHRASE_FILE\n"));
        assert!(wrapper.contains("security find-generic-password -s peergent -w"));
        assert!(wrapper.contains("secret-tool lookup service peergent"));
        assert!(wrapper.contains(&format!("exec {quoted_bin} --data-dir {quoted_data} mcp")));
        assert!(!wrapper.contains("PEERGENT_PASSPHRASE=secret"));
        assert!(wrapper.contains(&format!("peergent setup {}", agent.cli_name())));

        let hook = templates::hook_launcher_script(agent, binary, data);
        assert!(hook.contains("#!/bin/sh"));
        assert!(hook.contains("unset PEERGENT_PASSPHRASE\n"));
        assert!(hook.contains("unset PEERGENT_CONNECTOR_PASSPHRASE_FILE\n"));
        assert!(!hook.contains("vault"));
        assert!(!hook.contains("connector-worker"));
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
    assert!(js.contains("delete env.PEERGENT_CONNECTOR_PASSPHRASE_FILE"));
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

#[test]
fn antigravity_manifest_mcp_and_hooks_shapes() {
    let manifest = templates::antigravity_manifest("9.9.9-test");
    let parsed: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(parsed["name"], "peergent");
    assert_eq!(parsed["displayName"], "Peergent");
    assert_eq!(parsed["version"], "9.9.9-test");
    assert!(parsed["description"].as_str().unwrap().contains("Peergent"));
    assert_eq!(parsed["author"]["name"], "Peergent");
    assert_eq!(parsed["license"], "Apache-2.0");
    assert!(parsed["keywords"].as_array().is_some_and(|k| !k.is_empty()));
    assert!(parsed.get("$schema").is_none());
    assert!(parsed.get("logo").is_none());
    assert!(!manifest.contains("http://") && !manifest.contains("https://"));
    assert!(!manifest.contains("passphrase"));

    let wrapper = Path::new("/home/u/.gemini/config/plugins/peergent/mcp-wrapper.sh");
    let mcp = templates::antigravity_mcp_config(wrapper);
    let parsed: serde_json::Value = serde_json::from_str(&mcp).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({
            "mcpServers": {
                "peergent": {
                    "command": "/home/u/.gemini/config/plugins/peergent/mcp-wrapper.sh",
                    "args": [],
                }
            }
        })
    );
    assert!(mcp.ends_with('\n'));
    assert!(!mcp.contains("passphrase"));

    let hooks = templates::antigravity_hooks_json();
    let parsed: serde_json::Value = serde_json::from_str(&hooks).unwrap();
    let top = parsed.as_object().unwrap();
    assert_eq!(top.len(), 1);
    let group = top["peergent"].as_object().unwrap();
    let mut keys: Vec<&str> = group.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["SessionStart", "enabled"]);
    assert_eq!(group["enabled"], true);
    let handlers = group["SessionStart"].as_array().unwrap();
    assert_eq!(handlers.len(), 1);
    let handler = handlers[0].as_object().unwrap();
    assert_eq!(handler.len(), 3);
    assert_eq!(handler["type"], "command");
    assert_eq!(
        handler["command"],
        "./scripts/hook.sh SessionStart # peergent-adapter"
    );
    assert_eq!(handler["timeout"], 5);
    assert!(handler["timeout"].is_i64());
    for forbidden in [
        "PreToolUse",
        "PostToolUse",
        "PreInvocation",
        "PostInvocation",
        "Stop",
        "decision",
        "continue",
        "userMessage",
        "terminationBehavior",
        "passphrase",
        "http://",
        "https://",
    ] {
        assert!(
            !hooks.contains(forbidden),
            "hooks.json contains {forbidden}"
        );
    }
    assert!(hooks.ends_with('\n'));
}

#[test]
fn antigravity_hook_launcher_uses_antigravity_agent_and_fail_open_conventions() {
    let binary = Path::new("/opt/peergent bin/peergent");
    let data = Path::new("/home/u/.peergent");
    let launcher = templates::hook_launcher_script(Agent::Antigravity, binary, data);
    assert!(launcher.contains("--agent 'antigravity'"));
    assert!(launcher.contains("--event \"${1:-}\""));
    assert!(launcher.contains("unset PEERGENT_PASSPHRASE"));
    assert!(launcher.contains("|| exit 0"));
    assert!(!launcher.contains("set -e"));
    assert!(!launcher.contains("userMessage"));
    assert_sh_syntax("scripts-hook.sh", &launcher);
}

#[test]
fn template_placeholders_do_not_collide_with_path_contents() {
    let binary =
        Path::new("/tmp/peergent__DATA__/__BIN__/__AGENT__/__PEERGENT_DATA__/__PEERGENT_BIN__/bin");
    let data = Path::new("/home/u/__BIN__/__PEERGENT_BIN__/data");
    let binary_str = binary.to_string_lossy().into_owned();
    let data_str = data.to_string_lossy().into_owned();

    for agent in Agent::ALL_INSTALLABLE {
        let wrapper = templates::mcp_wrapper_script(agent, binary, data);
        assert!(
            wrapper.contains(&format!(
                "exec {} --data-dir {} mcp",
                templates::shell_quote(&binary_str),
                templates::shell_quote(&data_str)
            )),
            "wrapper corrupted for {agent:?}: {wrapper}"
        );
        assert_sh_syntax("mcp-wrapper.sh", &wrapper);
        let hook = templates::hook_launcher_script(agent, binary, data);
        assert!(
            hook.contains(&format!("BIN={}", templates::shell_quote(&binary_str))),
            "hook BIN corrupted for {agent:?}: {hook}"
        );
        assert!(
            hook.contains(&format!("DATA={}", templates::shell_quote(&data_str))),
            "hook DATA corrupted for {agent:?}: {hook}"
        );
        assert_sh_syntax("hook.sh", &hook);
    }

    let js = templates::opencode_plugin_js(binary, data);
    assert!(js.contains(&format!(
        "const BIN = {};",
        templates::js_string_literal(&binary_str)
    )));
    assert!(js.contains(&format!(
        "const DATA = {};",
        templates::js_string_literal(&data_str)
    )));

    let manifest = templates::antigravity_manifest("1.0.0");
    assert!(manifest.contains("\"name\": \"peergent\""));
    let wrapper_path = Path::new("/tmp/plugin__PEERGENT_DATA__/mcp-wrapper.sh");
    let mcp = templates::antigravity_mcp_config(wrapper_path);
    let parsed: serde_json::Value = serde_json::from_str(&mcp).unwrap();
    assert_eq!(
        parsed["mcpServers"]["peergent"]["command"],
        wrapper_path.to_string_lossy().as_ref()
    );
}
