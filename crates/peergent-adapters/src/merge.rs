use std::path::Path;

use serde_json::{Map, Value};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value as TomlValue};

use crate::error::MergeError;
use crate::templates::shell_quote;

const HANDLER_MARKER: &str = "# peergent-adapter";

fn json_shape_error() -> MergeError {
    MergeError {
        kind: "JSON",
        line: None,
        column: None,
    }
}

fn toml_shape_error() -> MergeError {
    MergeError {
        kind: "TOML",
        line: None,
        column: None,
    }
}

fn parse_json_object(existing: Option<&[u8]>) -> Result<Map<String, Value>, MergeError> {
    let Some(bytes) = existing else {
        return Ok(Map::new());
    };
    if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|err| MergeError {
        kind: "JSON",
        line: Some(err.line()),
        column: Some(err.column()),
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(json_shape_error()),
    }
}

fn serialize_json(root: &Map<String, Value>) -> Result<Vec<u8>, MergeError> {
    let mut bytes =
        serde_json::to_vec_pretty(&Value::Object(root.clone())).map_err(|_| json_shape_error())?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Validate the hooks structure and drop every handler whose command carries
/// our marker, including handlers in events we do not manage. Empty groups and
/// empty event arrays left behind are removed.
fn sanitize_hooks(root: &mut Map<String, Value>) -> Result<(), MergeError> {
    let Some(hooks_value) = root.get_mut("hooks") else {
        return Ok(());
    };
    let Some(hooks) = hooks_value.as_object_mut() else {
        return Err(json_shape_error());
    };
    let mut empty_events = Vec::new();
    for (event, event_value) in hooks.iter_mut() {
        let Some(groups) = event_value.as_array_mut() else {
            return Err(json_shape_error());
        };
        let mut kept_groups = Vec::new();
        for mut group in groups.drain(..) {
            let Some(group_obj) = group.as_object_mut() else {
                return Err(json_shape_error());
            };
            let mut keep_group = true;
            if let Some(handlers_value) = group_obj.get_mut("hooks") {
                let Some(handlers) = handlers_value.as_array_mut() else {
                    return Err(json_shape_error());
                };
                let mut kept_handlers = Vec::new();
                for handler in handlers.drain(..) {
                    let Some(handler_obj) = handler.as_object() else {
                        return Err(json_shape_error());
                    };
                    if let Some(command) = handler_obj.get("command") {
                        let Some(command) = command.as_str() else {
                            return Err(json_shape_error());
                        };
                        if command.contains(HANDLER_MARKER) {
                            continue;
                        }
                    }
                    kept_handlers.push(handler);
                }
                *handlers = kept_handlers;
                if handlers.is_empty() {
                    keep_group = false;
                }
            }
            if keep_group {
                kept_groups.push(group);
            }
        }
        *groups = kept_groups;
        if groups.is_empty() {
            empty_events.push(event.clone());
        }
    }
    for event in empty_events {
        hooks.remove(&event);
    }
    Ok(())
}

fn command_handler(command: String, status_message: Option<&str>) -> Value {
    let mut handler = Map::new();
    handler.insert("type".to_string(), Value::String("command".to_string()));
    handler.insert("command".to_string(), Value::String(command));
    handler.insert("timeout".to_string(), Value::from(5));
    if let Some(status_message) = status_message {
        handler.insert(
            "statusMessage".to_string(),
            Value::String(status_message.to_string()),
        );
    }
    Value::Object(handler)
}

fn append_hook_groups(
    root: &mut Map<String, Value>,
    additions: Vec<(String, Option<String>, Value)>,
) -> Result<(), MergeError> {
    let hooks_value = root
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks) = hooks_value.as_object_mut() else {
        return Err(json_shape_error());
    };
    for (event, matcher, handler) in additions {
        let mut group = Map::new();
        if let Some(matcher) = matcher {
            group.insert("matcher".to_string(), Value::String(matcher));
        }
        group.insert("hooks".to_string(), Value::Array(vec![handler]));
        let entry = hooks
            .entry(event)
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(groups) = entry.as_array_mut() else {
            return Err(json_shape_error());
        };
        groups.push(Value::Object(group));
    }
    Ok(())
}

fn hook_additions(
    launcher: &Path,
    events: &[(&str, Option<&str>)],
    status_message: Option<&str>,
) -> Vec<(String, Option<String>, Value)> {
    let quoted = shell_quote(&launcher.to_string_lossy());
    events
        .iter()
        .map(|(event, matcher)| {
            (
                (*event).to_string(),
                matcher.map(str::to_string),
                command_handler(format!("{quoted} {event} {HANDLER_MARKER}"), status_message),
            )
        })
        .collect()
}

/// Merge Peergent hooks into Claude Code `settings.json` bytes.
pub fn merge_claude_settings(
    existing: Option<&[u8]>,
    launcher: &Path,
) -> Result<Vec<u8>, MergeError> {
    let mut root = parse_json_object(existing)?;
    sanitize_hooks(&mut root)?;
    let additions = hook_additions(
        launcher,
        &[
            ("SessionStart", None),
            ("UserPromptSubmit", None),
            ("Notification", Some("idle_prompt")),
        ],
        None,
    );
    append_hook_groups(&mut root, additions)?;
    serialize_json(&root)
}

/// Merge the Peergent stdio MCP entry into Claude Code's `.claude.json` bytes.
pub fn merge_claude_state(
    existing: Option<&[u8]>,
    mcp_wrapper: &Path,
) -> Result<Vec<u8>, MergeError> {
    let mut root = parse_json_object(existing)?;
    if let Some(servers) = root.get("mcpServers")
        && !servers.is_object()
    {
        return Err(json_shape_error());
    }
    if root.get("mcpServers").is_none() {
        root.insert("mcpServers".to_string(), Value::Object(Map::new()));
    }
    let Some(servers) = root.get_mut("mcpServers").and_then(Value::as_object_mut) else {
        return Err(json_shape_error());
    };
    let mut preserved_env = Value::Object(Map::new());
    if let Some(existing_entry) = servers.get("peergent") {
        let Some(entry) = existing_entry.as_object() else {
            return Err(json_shape_error());
        };
        if entry.contains_key("url") || entry.contains_key("headers") {
            return Err(json_shape_error());
        }
        if let Some(entry_type) = entry.get("type")
            && entry_type.as_str() != Some("stdio")
        {
            return Err(json_shape_error());
        }
        if let Some(env) = entry.get("env") {
            if !env.is_object() {
                return Err(json_shape_error());
            }
            preserved_env = env.clone();
        }
    }
    let mut clean = Map::new();
    clean.insert("type".to_string(), Value::String("stdio".to_string()));
    clean.insert(
        "command".to_string(),
        Value::String(mcp_wrapper.to_string_lossy().into_owned()),
    );
    clean.insert("args".to_string(), Value::Array(Vec::new()));
    clean.insert("env".to_string(), preserved_env);
    servers.insert("peergent".to_string(), Value::Object(clean));
    serialize_json(&root)
}

/// Merge Peergent hooks into Codex CLI `hooks.json` bytes.
pub fn merge_codex_hooks(existing: Option<&[u8]>, launcher: &Path) -> Result<Vec<u8>, MergeError> {
    let mut root = parse_json_object(existing)?;
    sanitize_hooks(&mut root)?;
    let additions = hook_additions(
        launcher,
        &[
            ("SessionStart", None),
            ("UserPromptSubmit", None),
            ("Stop", None),
        ],
        Some("Checking Peergent"),
    );
    append_hook_groups(&mut root, additions)?;
    serialize_json(&root)
}

fn set_table_value_preserving_decor(table: &mut Table, key: &str, replacement: TomlValue) {
    if let Some(existing) = table.get_mut(key).and_then(Item::as_value_mut) {
        let decor = existing.decor().clone();
        let mut replacement = replacement;
        *replacement.decor_mut() = decor;
        *existing = replacement;
    } else {
        table.insert(key, Item::Value(replacement));
    }
}

fn set_inline_value_preserving_decor(inline: &mut InlineTable, key: &str, replacement: TomlValue) {
    if let Some(existing) = inline.get_mut(key) {
        let decor = existing.decor().clone();
        let mut replacement = replacement;
        *replacement.decor_mut() = decor;
        *existing = replacement;
    } else {
        inline.insert(key, replacement);
    }
}

fn set_codex_fields_in_table(peergent: &mut Table, wrapper_path: &Path) {
    set_table_value_preserving_decor(
        peergent,
        "command",
        TomlValue::from(wrapper_path.to_string_lossy().into_owned()),
    );
    set_table_value_preserving_decor(peergent, "args", TomlValue::Array(Array::new()));
}

fn set_codex_fields_in_inline(inline: &mut InlineTable, wrapper_path: &Path) {
    set_inline_value_preserving_decor(
        inline,
        "command",
        TomlValue::from(wrapper_path.to_string_lossy().into_owned()),
    );
    set_inline_value_preserving_decor(inline, "args", TomlValue::Array(Array::new()));
}

fn merge_codex_server_item(item: &mut Item, wrapper_path: &Path) -> Result<(), MergeError> {
    match item {
        Item::Table(table) => {
            set_codex_fields_in_table(table, wrapper_path);
            Ok(())
        }
        Item::Value(TomlValue::InlineTable(inline)) => {
            set_codex_fields_in_inline(inline, wrapper_path);
            Ok(())
        }
        _ => Err(toml_shape_error()),
    }
}

fn merge_codex_inline_servers(
    servers: &mut InlineTable,
    wrapper_path: &Path,
) -> Result<(), MergeError> {
    match servers.get_mut("peergent") {
        Some(TomlValue::InlineTable(inline)) => set_codex_fields_in_inline(inline, wrapper_path),
        Some(_) => return Err(toml_shape_error()),
        None => {
            servers.insert("peergent", TomlValue::InlineTable(InlineTable::new()));
            let Some(inline) = servers
                .get_mut("peergent")
                .and_then(TomlValue::as_inline_table_mut)
            else {
                return Err(toml_shape_error());
            };
            set_codex_fields_in_inline(inline, wrapper_path);
        }
    }
    Ok(())
}

/// Result of merging `[mcp_servers.peergent]` into Codex `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexConfigMerge {
    pub bytes: Vec<u8>,
    pub inline_hooks_present: bool,
}

/// Merge `[mcp_servers.peergent]` into Codex `config.toml` via `toml_edit`,
/// preserving comments, unrelated keys, and `hooks.state` trust data. Accepts
/// both standard tables and valid TOML inline tables for `mcp_servers` and
/// `mcp_servers.peergent`.
pub fn merge_codex_config(
    existing: Option<&[u8]>,
    wrapper_path: &Path,
) -> Result<CodexConfigMerge, MergeError> {
    let mut doc = match existing {
        None => DocumentMut::default(),
        Some(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| toml_shape_error())?;
            if text.trim().is_empty() {
                DocumentMut::default()
            } else {
                text.parse::<DocumentMut>().map_err(|_| MergeError {
                    kind: "TOML",
                    line: None,
                    column: None,
                })?
            }
        }
    };
    // `[hooks.state.*]` holds Codex hook trust state, not inline hook definitions.
    let inline_hooks_present = match doc.as_table().get("hooks") {
        Some(Item::Table(table)) => table.iter().any(|(key, _)| key != "state"),
        Some(Item::Value(TomlValue::InlineTable(table))) => {
            table.iter().any(|(key, _)| key != "state")
        }
        Some(_) => true,
        None => false,
    };
    let root = doc.as_table_mut();
    if root.get("mcp_servers").is_none() {
        let mut table = Table::new();
        table.set_implicit(true);
        root.insert("mcp_servers", Item::Table(table));
    }
    let Some(servers_item) = root.get_mut("mcp_servers") else {
        return Err(toml_shape_error());
    };
    match servers_item {
        Item::Table(servers) => match servers.get_mut("peergent") {
            Some(peergent) => merge_codex_server_item(peergent, wrapper_path)?,
            None => {
                let mut table = Table::new();
                table.set_implicit(false);
                servers.insert("peergent", Item::Table(table));
                let Some(peergent) = servers.get_mut("peergent").and_then(Item::as_table_mut)
                else {
                    return Err(toml_shape_error());
                };
                set_codex_fields_in_table(peergent, wrapper_path);
            }
        },
        Item::Value(TomlValue::InlineTable(servers)) => {
            merge_codex_inline_servers(servers, wrapper_path)?;
        }
        _ => return Err(toml_shape_error()),
    }
    Ok(CodexConfigMerge {
        bytes: doc.to_string().into_bytes(),
        inline_hooks_present,
    })
}
