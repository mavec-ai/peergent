/// Supported host harnesses plus the generic MCP snippet pseudo-agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Agent {
    Opencode,
    ClaudeCode,
    Codex,
    Gemini,
    Antigravity,
    GenericMcp,
}

impl Agent {
    pub const ALL_INSTALLABLE: [Agent; 5] = [
        Agent::Opencode,
        Agent::ClaudeCode,
        Agent::Codex,
        Agent::Gemini,
        Agent::Antigravity,
    ];

    pub fn parse_cli(raw: &str) -> Option<Agent> {
        match raw {
            "opencode" => Some(Agent::Opencode),
            "claude-code" => Some(Agent::ClaudeCode),
            "codex" => Some(Agent::Codex),
            "gemini" => Some(Agent::Gemini),
            "antigravity" => Some(Agent::Antigravity),
            "mcp" => Some(Agent::GenericMcp),
            _ => None,
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            Agent::Opencode => "opencode",
            Agent::ClaudeCode => "claude-code",
            Agent::Codex => "codex",
            Agent::Gemini => "gemini",
            Agent::Antigravity => "antigravity",
            Agent::GenericMcp => "mcp",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Agent::Opencode => "OpenCode",
            Agent::ClaudeCode => "Claude Code",
            Agent::Codex => "Codex CLI",
            Agent::Gemini => "Gemini CLI",
            Agent::Antigravity => "Antigravity CLI",
            Agent::GenericMcp => "Generic MCP",
        }
    }

    pub fn hook_agent_name(self) -> Option<&'static str> {
        match self {
            Agent::Opencode => Some("opencode"),
            Agent::ClaudeCode => Some("claude-code"),
            Agent::Codex => Some("codex"),
            Agent::Gemini => Some("gemini"),
            Agent::Antigravity => Some("antigravity"),
            Agent::GenericMcp => None,
        }
    }
}
