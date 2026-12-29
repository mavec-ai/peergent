//! Process supervision and ACP v1 client loop for one drafting run.

use std::{
    path::PathBuf,
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use agent_client_protocol::{
    ByteStreams, Client, Error, ErrorCode, is_incoming_transport_closed, on_receive_notification,
    on_receive_request,
    schema::ProtocolVersion,
    v1::{
        ConnectionTo,
        schema::{
            ContentBlock, Implementation, InitializeRequest, NewSessionRequest, PromptRequest,
            RequestPermissionRequest, SessionNotification, TextContent,
        },
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStderr, ChildStdout, Command},
    time::timeout,
};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use peergent_sandbox::{EgressProxy, EgressReport, SandboxConfig, SandboxSeedFile, ScopeHandle};

#[cfg(feature = "test-support")]
use crate::workspace::filtered_child_env;
use crate::{
    collector::{RunCollector, sanitize_agent_info},
    config::AcpRuntime,
    error::AcpError,
    prompt::{AcpDraftRequest, build_prompt, sanitize_error_text, sanitize_text, sanitize_trimmed},
    staging::stage_opencode_home,
    types::AcpRunReport,
    workspace::{LaunchControl, Workspace},
};

/// Maximum bytes in one newline-delimited ACP message read from the harness.
pub const MAX_ACP_FRAME_BYTES: usize = 1_048_576;
/// Maximum total bytes of harness stdout forwarded during one run.
pub const MAX_ACP_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// Maximum bytes of harness stderr kept for crash diagnostics.
pub const MAX_ACP_STDERR_BYTES: usize = 2_048;

const NATURAL_EXIT_WAIT: Duration = Duration::from_secs(1);
#[cfg(unix)]
const TERM_GRACE: Duration = Duration::from_secs(1);
const KILL_GRACE: Duration = Duration::from_secs(5);
const ERROR_PROBE_WAIT: Duration = Duration::from_millis(200);
const STDERR_DRAIN_WAIT: Duration = Duration::from_millis(300);
const PUMP_DRAIN_WAIT: Duration = Duration::from_millis(200);
const STDOUT_CHUNK: usize = 8 * 1024;
const DUPLEX_BUFFER: usize = 64 * 1024;
const MAX_STDERR_IN_ERROR_CHARS: usize = 400;
#[cfg(feature = "test-support")]
const MAX_COMMAND_DISPLAY_CHARS: usize = 120;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl AcpRuntime {
    /// Run one drafting turn against the configured ACP agent.
    ///
    /// Production runs require the strict Linux bubblewrap sandbox and fail
    /// closed everywhere else. Never panics on harness behavior: every failure,
    /// timeout, or protocol error is reported in [`AcpRunReport::outcome`] with
    /// telemetry collected so far.
    pub async fn run(&self, request: &AcpDraftRequest<'_>) -> AcpRunReport {
        let label = self.agent_label().to_string();
        let prompt = match build_prompt(request) {
            Ok(prompt) => prompt,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        #[cfg(feature = "test-support")]
        if self.is_unsandboxed_for_tests() {
            return self.run_unsandboxed(label, prompt).await;
        }
        self.run_sandboxed(label, prompt).await
    }

    fn validate_sandbox_spec(&self) -> Result<(), AcpError> {
        let spec = self.agent();
        if spec.label() == "opencode" && spec.command() == "opencode" && spec.args() == ["acp"] {
            Ok(())
        } else {
            Err(AcpError::UnsupportedHarness(
                "Phase 1 supports only the `opencode` preset (`opencode acp`) under the strict Linux bubblewrap sandbox"
                    .to_string(),
            ))
        }
    }

    fn resolve_opencode_binary(&self) -> Result<PathBuf, AcpError> {
        let path_var = std::env::var_os("PATH").ok_or_else(|| {
            AcpError::UnsupportedHarness(
                "opencode executable not found: PATH is not set".to_string(),
            )
        })?;
        crate::staging::find_opencode_in_path(&path_var).ok_or_else(|| {
            AcpError::UnsupportedHarness("opencode executable not found in PATH".to_string())
        })
    }

    async fn run_sandboxed(&self, label: String, prompt: String) -> AcpRunReport {
        if let Err(err) = self.validate_sandbox_spec() {
            return empty_report_with(label, err, "none", EgressReport::default());
        }
        let diagnostics = peergent_sandbox::diagnose_with_limits(&self.resource_limits());
        if !diagnostics.available {
            return empty_report_with(
                label,
                AcpError::SandboxUnavailable(format!(
                    "{} — {}",
                    diagnostics.reason, diagnostics.remediation
                )),
                "none",
                EgressReport::default(),
            );
        }
        let harness_path = match self.resolve_opencode_binary() {
            Ok(path) => path,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        let harness = match peergent_sandbox::validate_linux_elf_executable(&harness_path) {
            Ok(path) => path,
            Err(err) => {
                return empty_report_with(
                    label,
                    AcpError::UnsupportedHarness(format!(
                        "invalid opencode executable: {} ({err})",
                        err.code()
                    )),
                    "none",
                    EgressReport::default(),
                );
            }
        };
        let workspace = match Workspace::create() {
            Ok(workspace) => workspace,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        let control = match LaunchControl::create() {
            Ok(control) => control,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        let staged = match stage_opencode_home(
            &workspace.home_path(),
            self.auth_path(),
            self.auth_providers(),
            self.model(),
            None,
        ) {
            Ok(staged) => staged,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        let _ = (staged.source, &staged.providers, &staged.model);
        let proxy_socket = control.path().join("proxy.sock");
        let proxy = match EgressProxy::start_unix(self.allowed_hosts().to_vec(), &proxy_socket) {
            Ok(proxy) => proxy,
            Err(err) => {
                return empty_report_with(
                    label,
                    AcpError::EgressProxy(err.to_string()),
                    "none",
                    EgressReport::default(),
                );
            }
        };
        if let Err(err) = proxy.write_token_file(&control.path().join("token")) {
            let egress = proxy.shutdown();
            return empty_report_with(
                label,
                AcpError::EgressProxy(err.to_string()),
                "bubblewrap",
                egress,
            );
        }
        let relay = match self.relay_binary() {
            Some(path) => path.to_path_buf(),
            None => {
                let egress = proxy.shutdown();
                return empty_report_with(
                    label,
                    AcpError::SandboxLaunch(
                        "Linux sandbox relay binary is not configured".to_string(),
                    ),
                    "bubblewrap",
                    egress,
                );
            }
        };
        let home = workspace.home_path();
        let seed_files = vec![
            SandboxSeedFile {
                host_path: home.join(".local/share/opencode/auth.json"),
                guest_path: PathBuf::from("/workspace/home/.local/share/opencode/auth.json"),
            },
            SandboxSeedFile {
                host_path: home.join(".config/opencode/opencode.json"),
                guest_path: PathBuf::from("/workspace/home/.config/opencode/opencode.json"),
            },
        ];
        let config = SandboxConfig {
            workspace_host: workspace.path().to_path_buf(),
            harness_host: harness,
            harness_args: vec!["acp".to_string()],
            relay_host: relay,
            control_dir_host: control.path().to_path_buf(),
            seed_files,
            resource_limits: self.resource_limits(),
            timeout: self.timeout(),
        };
        let launch = match peergent_sandbox::prepare_launch(&config) {
            Ok(launch) => launch,
            Err(err) => {
                let egress = proxy.shutdown();
                return empty_report_with(
                    label,
                    AcpError::SandboxLaunch(format!("{}: {err}", err.code())),
                    "bubblewrap",
                    egress,
                );
            }
        };
        let guest_cwd = launch.guest_cwd.clone();
        let backend = launch.backend.to_string();
        let scope = launch.scope_handle();
        let mut command = Command::new(&launch.program);
        command.args(&launch.args);
        command.env_clear();
        for (key, value) in &launch.env {
            command.env(key, value);
        }
        command.current_dir(&launch.host_cwd);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        let spawn_result = command.spawn();
        drop(launch);
        let child = match spawn_result {
            Ok(child) => child,
            Err(err) => {
                if let Some(scope) = scope {
                    let _ = scope.kill();
                }
                let egress = proxy.shutdown();
                return empty_report_with(
                    label,
                    AcpError::Spawn {
                        command: "bwrap".to_string(),
                        message: sanitize_text(&err.to_string(), 240),
                    },
                    &backend,
                    egress,
                );
            }
        };
        let mut report = supervise_acp_run(
            child,
            label,
            prompt,
            self.timeout(),
            guest_cwd,
            backend,
            EgressReport::default(),
            scope,
        )
        .await;
        report.egress = proxy.shutdown();
        drop(control);
        drop(workspace);
        report
    }

    #[cfg(feature = "test-support")]
    async fn run_unsandboxed(&self, label: String, prompt: String) -> AcpRunReport {
        let workspace = match Workspace::create() {
            Ok(workspace) => workspace,
            Err(err) => return empty_report_with(label, err, "none", EgressReport::default()),
        };
        let spec = self.agent();
        let mut command = Command::new(spec.command());
        command.args(spec.args());
        command.current_dir(workspace.path());
        command.env_clear();
        command.envs(filtered_child_env(std::env::vars_os(), workspace.path()));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        let child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                return empty_report_with(
                    label,
                    AcpError::Spawn {
                        command: sanitize_text(spec.command(), MAX_COMMAND_DISPLAY_CHARS),
                        message: sanitize_text(&err.to_string(), 240),
                    },
                    "none",
                    EgressReport::default(),
                );
            }
        };
        let report = supervise_acp_run(
            child,
            label,
            prompt,
            self.timeout(),
            workspace.path().to_path_buf(),
            "none".to_string(),
            EgressReport::default(),
            None,
        )
        .await;
        drop(workspace);
        report
    }
}

#[allow(clippy::too_many_arguments)]
async fn supervise_acp_run(
    child: Child,
    label: String,
    prompt: String,
    timeout_duration: Duration,
    session_cwd: PathBuf,
    backend: String,
    egress: EgressReport,
    scope: Option<ScopeHandle>,
) -> AcpRunReport {
    let mut guard = ChildGuard::new(child, scope);
    let pipes = guard.child.as_mut().and_then(|child| {
        Some((
            child.stdin.take()?,
            child.stdout.take()?,
            child.stderr.take()?,
        ))
    });
    let Some((stdin, stdout, stderr)) = pipes else {
        guard.terminate_and_reap().await;
        return empty_report_with(
            label,
            AcpError::Spawn {
                command: "agent".to_string(),
                message: "failed to capture agent stdio pipes".to_string(),
            },
            &backend,
            egress,
        );
    };
    let collector = Arc::new(Mutex::new(RunCollector::new()));
    let stderr_tail = Arc::new(Mutex::new(StderrTail::default()));

    let (duplex_reader, duplex_writer) = tokio::io::duplex(DUPLEX_BUFFER);
    let transport = ByteStreams::new(stdin.compat_write(), duplex_reader.compat());
    let mut stdout_task = tokio::spawn(pump_stdout(stdout, duplex_writer, collector.clone()));
    let mut stderr_task = tokio::spawn(read_stderr(stderr, stderr_tail.clone()));

    let notify_collector = collector.clone();
    let permission_collector = collector.clone();
    let init_collector = collector.clone();
    let session_collector = collector.clone();
    let prompt_collector = collector.clone();

    let connection =
        Client
            .v1()
            .name("peergent")
            .on_receive_notification(
                async move |notification: SessionNotification, _cx| {
                    lock(&notify_collector).on_notification(&notification);
                    Ok(())
                },
                on_receive_notification!(),
            )
            .on_receive_request(
                async move |request: RequestPermissionRequest, responder, _cx| {
                    let response = lock(&permission_collector).answer_permission(&request);
                    responder.respond(response)
                },
                on_receive_request!(),
            )
            .connect_with(
                transport,
                async move |cx: ConnectionTo<agent_client_protocol::Agent>| {
                    let init = cx
                        .send_request(InitializeRequest::new(ProtocolVersion::V1).client_info(
                            Implementation::new("peergent", env!("CARGO_PKG_VERSION")),
                        ))
                        .block_task()
                        .await?;
                    if init.protocol_version != ProtocolVersion::V1 {
                        lock(&init_collector).protocol_version_mismatch =
                            Some(init.protocol_version.as_u16());
                        return Err(Error::invalid_params().data("unsupported protocol version"));
                    }
                    if let Some(info) = init.agent_info.as_ref() {
                        lock(&init_collector).agent_info = Some(sanitize_agent_info(info));
                    }
                    let session = cx
                        .send_request(
                            NewSessionRequest::new(session_cwd.clone()).mcp_servers(Vec::new()),
                        )
                        .block_task()
                        .await?;
                    lock(&session_collector).set_session(session.session_id.0.as_ref());
                    let response = cx
                        .send_request(PromptRequest::new(
                            session.session_id.clone(),
                            vec![ContentBlock::Text(TextContent::new(prompt))],
                        ))
                        .block_task()
                        .await?;
                    lock(&prompt_collector).stop_reason = Some(response.stop_reason);
                    Ok(())
                },
            );

    let (timed_out, connection_result) = match timeout(timeout_duration, connection).await {
        Ok(result) => (false, Some(result)),
        Err(_) => (true, None),
    };

    let mut natural_exit: Option<ExitStatus> = None;
    let peer_error: Option<Error>;
    if timed_out {
        if let WaitOutcome::Exited(status) = guard.wait_bounded(ERROR_PROBE_WAIT).await {
            natural_exit = Some(status);
        }
        guard.terminate_and_reap().await;
        peer_error = None;
    } else {
        match connection_result {
            Some(Ok(())) => {
                if let WaitOutcome::Exited(status) = guard.wait_bounded(NATURAL_EXIT_WAIT).await {
                    natural_exit = Some(status);
                }
                guard.terminate_and_reap().await;
                peer_error = None;
            }
            Some(Err(err)) => {
                if let WaitOutcome::Exited(status) = guard.wait_bounded(ERROR_PROBE_WAIT).await {
                    natural_exit = Some(status);
                }
                guard.terminate_and_reap().await;
                peer_error = Some(err);
            }
            None => unreachable!("timeout is handled above"),
        }
    }

    let stderr_text = if timeout(STDERR_DRAIN_WAIT, &mut stderr_task).await.is_ok() {
        lock(&stderr_tail).text()
    } else {
        stderr_task.abort();
        lock(&stderr_tail).text()
    };
    if timeout(PUMP_DRAIN_WAIT, &mut stdout_task).await.is_err() {
        stdout_task.abort();
    }

    let (
        classified,
        oversized_frame,
        stream_overflow,
        protocol_mismatch,
        tool_calls,
        denials,
        denial_count,
    ) = {
        let collected = lock(&collector);
        (
            collected.classify(),
            collected.oversized_frame,
            collected.stream_overflow,
            collected.protocol_version_mismatch,
            collected.tool_calls(),
            collected.permission_denials.clone(),
            collected.permission_denied_count,
        )
    };

    let outcome = if oversized_frame {
        Err(AcpError::OversizedFrame {
            limit: MAX_ACP_FRAME_BYTES,
        })
    } else if stream_overflow {
        Err(AcpError::StreamTooLarge {
            limit: MAX_ACP_STREAM_BYTES,
        })
    } else if let Some(version) = protocol_mismatch {
        Err(AcpError::UnsupportedProtocolVersion(version))
    } else if timed_out {
        Err(AcpError::Timeout(timeout_duration))
    } else if let Some(err) = peer_error {
        Err(map_peer_error(err, natural_exit, &stderr_text))
    } else {
        classified
    };

    drop(guard);
    AcpRunReport {
        agent: label,
        outcome,
        tool_calls,
        permission_denials: denials,
        permission_denied_count: denial_count,
        backend,
        egress,
    }
}

fn empty_report_with(
    agent: String,
    error: AcpError,
    backend: &str,
    egress: EgressReport,
) -> AcpRunReport {
    AcpRunReport {
        agent,
        outcome: Err(error),
        tool_calls: 0,
        permission_denials: Vec::new(),
        permission_denied_count: 0,
        backend: backend.to_string(),
        egress,
    }
}

/// Extract the peer-negotiated protocol version from SDK 5.10 initialize errors.
///
/// The SDK rejects initialize responses with a non-matching protocol version before
/// the typed response reaches our closure, with an `invalid_request` error whose data
/// reads either `required ACP protocol version 1 but peer negotiated <N>; ...` or
/// `unsupported ACP protocol version <N>; this endpoint only supports ...`. If the
/// wording ever changes this returns `None` and the error is surfaced as `Protocol`
/// (still fail closed).
fn negotiated_protocol_version(err: &Error) -> Option<u16> {
    if err.code != ErrorCode::INVALID_REQUEST {
        return None;
    }
    let data = err.data.as_ref()?.as_str()?;
    for marker in ["peer negotiated ", "unsupported ACP protocol version "] {
        if let Some(rest) = data.split(marker).nth(1) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(version) = digits.parse::<u16>() {
                return Some(version);
            }
        }
    }
    None
}

fn map_peer_error(err: Error, natural_exit: Option<ExitStatus>, stderr_text: &str) -> AcpError {
    if err.code == ErrorCode::AUTH_REQUIRED {
        return AcpError::AuthRequired(sanitize_error_text(&err.message));
    }
    if let Some(version) = negotiated_protocol_version(&err) {
        return AcpError::UnsupportedProtocolVersion(version);
    }
    if is_incoming_transport_closed(&err) {
        if let Some(status) = natural_exit {
            let stderr = sanitize_trimmed(stderr_text, MAX_STDERR_IN_ERROR_CHARS);
            let stderr_detail = if stderr.is_empty() {
                String::new()
            } else {
                format!("; stderr: {stderr}")
            };
            return AcpError::ProcessExited {
                status: status.to_string(),
                stderr_detail,
            };
        }
        let message = sanitize_error_text(&err.message);
        return AcpError::Protocol(if message.is_empty() {
            "connection closed".to_string()
        } else {
            format!("connection closed ({message})")
        });
    }
    let mut message = sanitize_error_text(&err.message);
    if let Some(data) = &err.data {
        let raw = data
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| data.to_string());
        let detail = sanitize_error_text(&raw);
        if !detail.is_empty() {
            if !message.is_empty() {
                message.push_str(": ");
            }
            message.push_str(&detail);
        }
    }
    if message.is_empty() {
        AcpError::Protocol(format!("agent error code {}", i32::from(err.code)))
    } else {
        AcpError::Protocol(format!("{message} (code {})", i32::from(err.code)))
    }
}

#[derive(Default)]
struct StderrTail {
    bytes: Vec<u8>,
}

impl StderrTail {
    fn push(&mut self, chunk: &[u8]) {
        if chunk.len() >= MAX_ACP_STDERR_BYTES {
            self.bytes.clear();
            self.bytes
                .extend_from_slice(&chunk[chunk.len() - MAX_ACP_STDERR_BYTES..]);
            return;
        }
        let overflow = self
            .bytes
            .len()
            .saturating_add(chunk.len())
            .saturating_sub(MAX_ACP_STDERR_BYTES);
        if overflow > 0 {
            self.bytes.drain(..overflow);
        }
        self.bytes.extend_from_slice(chunk);
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

async fn read_stderr(mut stderr: ChildStderr, tail: Arc<Mutex<StderrTail>>) {
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => lock(&tail).push(&buf[..n]),
        }
    }
}

/// Forward child stdout to the SDK through a bounded duplex pipe while enforcing both
/// a per-message frame cap and a total stream cap. On overflow the pump flags the
/// collector, stops forwarding, and drops the writer so the SDK sees EOF promptly.
async fn pump_stdout(
    mut stdout: ChildStdout,
    mut writer: tokio::io::DuplexStream,
    collector: Arc<Mutex<RunCollector>>,
) {
    let mut buf = [0u8; STDOUT_CHUNK];
    let mut line_len: usize = 0;
    let mut forwarded: usize = 0;
    loop {
        let n = match stdout.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let chunk = &buf[..n];
        for &byte in chunk {
            if byte == b'\n' {
                line_len = 0;
            } else {
                line_len = line_len.saturating_add(1);
                if line_len > MAX_ACP_FRAME_BYTES {
                    lock(&collector).oversized_frame = true;
                    return;
                }
            }
        }
        if forwarded.saturating_add(n) > MAX_ACP_STREAM_BYTES {
            lock(&collector).stream_overflow = true;
            return;
        }
        forwarded += n;
        if writer.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Result of a bounded child-exit wait.
enum WaitOutcome {
    /// The child exited and was reaped; its process group must not be signalled again.
    Exited(ExitStatus),
    /// The grace period elapsed; the leader is still unreaped (zombie or alive), so its
    /// PGID is still reserved and group signalling is safe.
    TimedOut,
    /// The wait failed or the child state is no longer known unreaped; never signal.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildState {
    /// Not reaped by us: a zombie or live leader keeps the PGID reserved.
    Unreaped,
    /// Reaped (we observed the exit status); PGID may be reused, never signal.
    Reaped,
    /// Reap state unknown (wait error); never signal.
    Unknown,
}

/// Owns the child process and enforces PID-reuse-safe cleanup.
struct ChildGuard {
    child: Option<Child>,
    #[cfg(unix)]
    pid: Option<u32>,
    state: ChildState,
    scope: Option<ScopeHandle>,
}

impl ChildGuard {
    fn new(child: Child, scope: Option<ScopeHandle>) -> Self {
        #[cfg(unix)]
        let pid = child.id();
        Self {
            child: Some(child),
            #[cfg(unix)]
            pid,
            state: ChildState::Unreaped,
            scope,
        }
    }

    fn cleanup_scope(&mut self) {
        if let Some(scope) = self.scope.take() {
            let _ = scope.kill();
        }
    }

    #[cfg(unix)]
    fn signal_group(pid: Option<u32>, signal: rustix::process::Signal) {
        let Some(pid) = pid else {
            return;
        };
        if pid <= 1 {
            return;
        }
        let Ok(raw) = i32::try_from(pid) else {
            return;
        };
        if let Some(pid) = rustix::process::Pid::from_raw(raw) {
            let _ = rustix::process::kill_process_group(pid, signal);
        }
    }

    /// Wait at most `grace` for the child to exit on its own.
    async fn wait_bounded(&mut self, grace: Duration) -> WaitOutcome {
        if self.state != ChildState::Unreaped {
            return WaitOutcome::Failed;
        }
        let Some(child) = self.child.as_mut() else {
            self.state = ChildState::Unknown;
            return WaitOutcome::Failed;
        };
        match timeout(grace, child.wait()).await {
            Ok(Ok(status)) => {
                self.state = ChildState::Reaped;
                WaitOutcome::Exited(status)
            }
            Ok(Err(_)) => {
                // Reap state unknown: never signal this process group again.
                self.state = ChildState::Unknown;
                WaitOutcome::Failed
            }
            Err(_) => WaitOutcome::TimedOut,
        }
    }

    /// TERM then KILL the process group, reaping the child. Signals are only ever sent
    /// while the child is proven unreaped (`TimedOut` from a bounded wait).
    async fn terminate_and_reap(&mut self) {
        if self.state != ChildState::Unreaped {
            self.cleanup_scope();
            return;
        }
        #[cfg(unix)]
        {
            Self::signal_group(self.pid, rustix::process::Signal::TERM);
            if !matches!(self.wait_bounded(TERM_GRACE).await, WaitOutcome::TimedOut)
                || self.state != ChildState::Unreaped
            {
                self.cleanup_scope();
                return;
            }
            self.cleanup_scope();
            Self::signal_group(self.pid, rustix::process::Signal::KILL);
        }
        #[cfg(not(unix))]
        {
            self.cleanup_scope();
            if let Some(child) = self.child.as_mut() {
                let _ = child.start_kill();
            }
        }
        let _ = self.wait_bounded(KILL_GRACE).await;
        self.cleanup_scope();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.state == ChildState::Unreaped
            && let Some(child) = self.child.as_mut()
        {
            // If the child already exited, `try_wait` reaps it and we must not signal a
            // potentially reused process group. If it is still unreaped, its PGID is
            // reserved and a group SIGKILL is safe. A try_wait error makes the state
            // unknown: send no signal at all.
            match child.try_wait() {
                Ok(Some(_)) => {
                    self.state = ChildState::Reaped;
                }
                Ok(None) => {
                    #[cfg(unix)]
                    Self::signal_group(self.pid, rustix::process::Signal::KILL);
                    let _ = child.start_kill();
                }
                Err(_) => {
                    // Send no signal: the PID may already have been reaped elsewhere.
                }
            }
        }
        // Unconditional: a scope may retain descendants even after the main
        // child is reaped (for example a detached setsid member or wrapper exit).
        self.cleanup_scope();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_tail_keeps_only_the_last_bounded_bytes() {
        let mut tail = StderrTail::default();
        tail.push(b"first");
        tail.push(b"second");
        assert_eq!(tail.text(), "firstsecond");

        tail.push(&vec![b'x'; MAX_ACP_STDERR_BYTES + 100]);
        assert_eq!(tail.bytes.len(), MAX_ACP_STDERR_BYTES);
        assert!(tail.bytes.iter().all(|&b| b == b'x'));

        tail.push(b"TAIL");
        assert_eq!(tail.bytes.len(), MAX_ACP_STDERR_BYTES);
        assert!(tail.text().ends_with("TAIL"));
    }

    #[test]
    fn signal_group_ignores_missing_or_invalid_pids() {
        // These must be no-ops and never touch pid 0/1 or the caller's own group.
        #[cfg(unix)]
        {
            ChildGuard::signal_group(None, rustix::process::Signal::KILL);
            ChildGuard::signal_group(Some(0), rustix::process::Signal::KILL);
            ChildGuard::signal_group(Some(1), rustix::process::Signal::KILL);
            ChildGuard::signal_group(Some(u32::MAX), rustix::process::Signal::KILL);
        }
    }

    #[test]
    fn negotiated_protocol_version_parses_sdk_error_data() {
        let err = Error::invalid_request().data(
            "required ACP protocol version 1 but peer negotiated 2; use a matching implementation",
        );
        assert_eq!(negotiated_protocol_version(&err), Some(2));
        let err = Error::invalid_request().data(
            "unsupported ACP protocol version 3; this endpoint only supports ACP protocol version 1",
        );
        assert_eq!(negotiated_protocol_version(&err), Some(3));
        let err = Error::invalid_request().data("unrelated");
        assert_eq!(negotiated_protocol_version(&err), None);
        let err = Error::invalid_params().data("peer negotiated 4");
        assert_eq!(negotiated_protocol_version(&err), None);
        let err = Error::invalid_request();
        assert_eq!(negotiated_protocol_version(&err), None);
    }
}
