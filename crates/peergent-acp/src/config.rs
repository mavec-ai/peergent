//! ACP agent presets, custom command parsing, and runtime configuration.

use std::{path::PathBuf, time::Duration};

use peergent_sandbox::ResourceLimits;

use crate::error::AcpConfigError;

/// Default overall timeout for one ACP drafting run.
pub const DEFAULT_ACP_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest timeout accepted by the CLI environment (`PEERGENT_ACP_TIMEOUT_SECS`).
pub const MAX_ACP_TIMEOUT_SECS: u64 = 3600;

/// Valid preset names and their commands.
pub const ACP_PRESETS: &[(&str, &str, &[&str])] = &[
    ("opencode", "opencode", &["acp"]),
    ("claude", "claude-agent-acp", &[]),
    ("codex", "codex-acp", &[]),
    ("gemini", "gemini", &["--acp"]),
];

/// Executable and arguments used to launch an ACP agent, plus a display label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpAgentSpec {
    label: String,
    command: String,
    args: Vec<String>,
}

impl AcpAgentSpec {
    /// Resolve a known harness preset (`opencode`, `claude`, `codex`, `gemini`).
    ///
    /// The name is trimmed and matched case-insensitively. Presets are direct argv
    /// mappings; the harness itself must already be installed and logged in.
    pub fn preset(name: &str) -> Result<Self, AcpConfigError> {
        let key = name.trim().to_ascii_lowercase();
        let Some((label, command, args)) = ACP_PRESETS.iter().find(|(label, _, _)| *label == key)
        else {
            return Err(AcpConfigError::UnknownPreset(name.trim().to_string()));
        };
        Ok(Self {
            label: (*label).to_string(),
            command: (*command).to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
        })
    }

    /// Parse a custom command line with shell-word rules (quotes supported).
    ///
    /// The command is executed directly (no shell), so metacharacters have no special
    /// meaning. The resulting label is `custom`.
    pub fn from_command_line(command_line: &str) -> Result<Self, AcpConfigError> {
        let tokens = shell_words::split(command_line)
            .map_err(|err| AcpConfigError::InvalidCommandLine(err.to_string()))?;
        let mut tokens = tokens.into_iter();
        let command = tokens.next().ok_or(AcpConfigError::EmptyCommand)?;
        if command.trim().is_empty() {
            return Err(AcpConfigError::EmptyCommand);
        }
        Ok(Self {
            label: "custom".to_string(),
            command,
            args: tokens.collect(),
        })
    }

    /// Construct a spec directly (used by tests and library callers).
    pub fn new(
        label: impl Into<String>,
        command: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            label: label.into(),
            command: command.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    /// Short label (`opencode`, `claude`, `codex`, `gemini`, or `custom`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Executable path or name.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Command-line arguments.
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

/// Runtime configuration for ACP drafting.
#[derive(Debug, Clone)]
pub struct AcpRuntime {
    agent: AcpAgentSpec,
    timeout: Duration,
    allowed_hosts: Vec<String>,
    auth_providers: Vec<String>,
    model: Option<String>,
    auth_path: Option<PathBuf>,
    relay_binary: Option<PathBuf>,
    resource_limits: ResourceLimits,
    #[cfg(feature = "test-support")]
    unsandboxed_for_tests: bool,
}

impl AcpRuntime {
    /// Create a sandbox-required runtime with the default 120 s timeout.
    ///
    /// Production constructors never disable the OS sandbox. The only
    /// unsandboxed constructor is compiled behind the non-default
    /// `test-support` feature for mock-harness protocol tests.
    pub fn new(agent: AcpAgentSpec) -> Self {
        Self {
            agent,
            timeout: DEFAULT_ACP_TIMEOUT,
            allowed_hosts: Vec::new(),
            auth_providers: vec![crate::staging::DEFAULT_AUTH_PROVIDER.to_string()],
            model: None,
            auth_path: None,
            relay_binary: None,
            resource_limits: ResourceLimits::default(),
            #[cfg(feature = "test-support")]
            unsandboxed_for_tests: false,
        }
    }

    /// Test-only unsandboxed constructor for mock ACP protocol/pipeline tests.
    #[cfg(feature = "test-support")]
    pub fn new_unsandboxed_for_tests(agent: AcpAgentSpec) -> Self {
        let mut runtime = Self::new(agent);
        runtime.unsandboxed_for_tests = true;
        runtime
    }

    /// Override the overall run timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Exact egress proxy allowlist (canonical DNS host names, port 443 only).
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = hosts;
        self
    }

    /// Selected OpenCode credential-store providers to stage per run.
    pub fn with_auth_providers(mut self, providers: Vec<String>) -> Self {
        self.auth_providers = providers;
        self
    }

    /// Optional explicit model (validated when staging).
    pub fn with_model(mut self, model: Option<String>) -> Self {
        self.model = model;
        self
    }

    /// Explicit credential-store path (tests/library use; never a CLI env).
    pub fn with_auth_path(mut self, path: PathBuf) -> Self {
        self.auth_path = Some(path);
        self
    }

    /// Explicit Linux relay binary (the Peergent CLI executable).
    pub fn with_relay_binary(mut self, path: PathBuf) -> Self {
        self.relay_binary = Some(path);
        self
    }

    /// Per-run resource limits (validated when the sandbox launch is prepared).
    pub fn with_resource_limits(mut self, limits: ResourceLimits) -> Self {
        self.resource_limits = limits;
        self
    }

    /// Configured agent specification.
    pub fn agent(&self) -> &AcpAgentSpec {
        &self.agent
    }

    /// Agent label used in status output and audits.
    pub fn agent_label(&self) -> &str {
        self.agent.label()
    }

    /// Overall run timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub(crate) fn auth_providers(&self) -> &[String] {
        &self.auth_providers
    }

    pub(crate) fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub(crate) fn auth_path(&self) -> Option<&std::path::Path> {
        self.auth_path.as_deref()
    }

    pub(crate) fn relay_binary(&self) -> Option<&std::path::Path> {
        self.relay_binary.as_deref()
    }

    pub(crate) fn resource_limits(&self) -> ResourceLimits {
        self.resource_limits
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn is_unsandboxed_for_tests(&self) -> bool {
        self.unsandboxed_for_tests
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_map_to_documented_commands() {
        let opencode = AcpAgentSpec::preset(" Opencode ").unwrap();
        assert_eq!(opencode.label(), "opencode");
        assert_eq!(opencode.command(), "opencode");
        assert_eq!(opencode.args(), ["acp"]);

        let claude = AcpAgentSpec::preset("claude").unwrap();
        assert_eq!(claude.command(), "claude-agent-acp");
        assert!(claude.args().is_empty());

        let codex = AcpAgentSpec::preset("CODEX").unwrap();
        assert_eq!(codex.command(), "codex-acp");
        assert!(codex.args().is_empty());

        let gemini = AcpAgentSpec::preset("gemini").unwrap();
        assert_eq!(gemini.command(), "gemini");
        assert_eq!(gemini.args(), ["--acp"]);

        for (label, command, args) in ACP_PRESETS {
            let spec = AcpAgentSpec::preset(label).unwrap();
            assert_eq!(spec.command(), *command);
            assert_eq!(spec.args().len(), args.len());
        }
    }

    #[test]
    fn unknown_preset_lists_valid_names() {
        let err = AcpAgentSpec::preset("  boss ").unwrap_err();
        assert_eq!(err, AcpConfigError::UnknownPreset("boss".to_string()));
        let text = err.to_string();
        for name in ["opencode", "claude", "codex", "gemini"] {
            assert!(text.contains(name), "{text}");
        }
    }

    #[test]
    fn custom_command_line_supports_quotes_and_rejects_bad_input() {
        let spec = AcpAgentSpec::from_command_line(
            "npx -y @agentclientprotocol/codex-acp --label \"two words\"",
        )
        .unwrap();
        assert_eq!(spec.label(), "custom");
        assert_eq!(spec.command(), "npx");
        assert_eq!(
            spec.args(),
            [
                "-y",
                "@agentclientprotocol/codex-acp",
                "--label",
                "two words"
            ]
        );

        assert_eq!(
            AcpAgentSpec::from_command_line("   ").unwrap_err(),
            AcpConfigError::EmptyCommand
        );
        assert!(matches!(
            AcpAgentSpec::from_command_line("agent 'unterminated").unwrap_err(),
            AcpConfigError::InvalidCommandLine(_)
        ));
    }

    #[test]
    fn runtime_defaults_to_120_seconds_and_can_override() {
        let runtime = AcpRuntime::new(AcpAgentSpec::preset("opencode").unwrap());
        assert_eq!(runtime.timeout(), DEFAULT_ACP_TIMEOUT);
        assert_eq!(runtime.resource_limits(), ResourceLimits::default());
        assert_eq!(runtime.timeout(), Duration::from_secs(120));
        assert_eq!(runtime.agent_label(), "opencode");
        let custom = runtime.with_timeout(Duration::from_millis(250));
        assert_eq!(custom.timeout(), Duration::from_millis(250));
        let direct = AcpAgentSpec::new("custom", "/bin/echo", ["hello"]);
        assert_eq!(direct.command(), "/bin/echo");
        assert_eq!(direct.args(), ["hello"]);
    }
}
