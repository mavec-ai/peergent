//! Configurable mock ACP v1 agent used only by tests.
//!
//! Behaviour is selected with `--mode <mode>`; optional flags:
//! `--report <path>` (atomic JSON report of prompt/cwd/env), `--gate-file <path>`
//! (gate mode waits for the file), `--pid-file <path>` + `--spawn-grandchild`
//! (process-group cleanup tests).

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use agent_client_protocol::{
    Agent, ByteStreams, Error, Result, on_receive_request,
    v1::{
        ConnectionTo, Responder,
        schema::{
            AgentCapabilities, ContentBlock, ContentChunk, Implementation, InitializeRequest,
            InitializeResponse, NewSessionRequest, NewSessionResponse, PermissionOption,
            PermissionOptionKind, PromptRequest, PromptResponse, ReadTextFileRequest,
            RequestPermissionOutcome, RequestPermissionRequest, SessionId, SessionNotification,
            SessionUpdate, StopReason, TextContent, ToolCall, ToolCallId, ToolCallStatus,
            ToolCallUpdate, ToolCallUpdateFields, ToolKind,
        },
    },
};
use serde_json::{Value, json};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

#[derive(Clone, Debug)]
struct Options {
    mode: String,
    report: Option<PathBuf>,
    gate_file: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    spawn_grandchild: bool,
    raw_version: u16,
}

fn parse_args() -> Options {
    let mut options = Options {
        mode: "ok".to_string(),
        report: None,
        gate_file: None,
        pid_file: None,
        spawn_grandchild: false,
        raw_version: 2,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mode" => options.mode = args.next().unwrap_or_default(),
            "--report" => options.report = args.next().map(PathBuf::from),
            "--gate-file" => options.gate_file = args.next().map(PathBuf::from),
            "--pid-file" => options.pid_file = args.next().map(PathBuf::from),
            "--spawn-grandchild" => options.spawn_grandchild = true,
            "--raw-version" => {
                options.raw_version = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(2);
            }
            other => {
                eprintln!("mock-acp-agent: ignoring unknown argument {other}");
            }
        }
    }
    options
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let options = parse_args();
    if options.mode.starts_with("raw_") {
        return run_raw(options).map_err(|_| Error::internal_error());
    }
    let mode = options.mode.clone();
    #[cfg(unix)]
    let _sigterm_task = if mode == "ignore_term_hang" {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => Some(tokio::spawn(async move {
                while sigterm.recv().await.is_some() {}
            })),
            Err(_) => None,
        }
    } else {
        None
    };
    let behavior = Arc::new(options);
    let init_behavior = behavior.clone();
    let session_behavior = behavior.clone();
    let prompt_behavior = behavior.clone();

    let result = Agent
        .v1()
        .name("mock-acp-agent")
        .on_receive_request(
            async move |initialize: InitializeRequest, responder, _cx| {
                let _ = &init_behavior;
                responder.respond(
                    InitializeResponse::new(initialize.protocol_version)
                        .agent_capabilities(AgentCapabilities::new())
                        .agent_info(
                            Implementation::new("mock-acp-agent", "1.0.0").title("Mock ACP Agent"),
                        ),
                )
            },
            on_receive_request!(),
        )
        .on_receive_request(
            async move |_request: NewSessionRequest, responder, _cx| {
                let _ = &session_behavior;
                responder.respond(NewSessionResponse::new("mock-session-1"))
            },
            on_receive_request!(),
        )
        .on_receive_request(
            async move |request: PromptRequest, responder, cx| {
                handle_prompt(prompt_behavior.clone(), request, responder, cx).await
            },
            on_receive_request!(),
        )
        .connect_to(ByteStreams::new(
            tokio::io::stdout().compat_write(),
            tokio::io::stdin().compat(),
        ))
        .await;
    if mode == "ignore_term_hang" {
        // Keep the process alive after stdin EOF (and ignore SIGTERM) so the client
        // must escalate to SIGKILL.
        std::future::pending::<()>().await;
    }
    result
}

fn prompt_text(request: &PromptRequest) -> String {
    request
        .prompt
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text(text) => Some(text.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn write_json_atomic(path: &Path, value: &Value) {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if fs::write(&tmp, value.to_string()).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

fn spawn_grandchild(options: &Options) -> Option<u32> {
    if !options.spawn_grandchild {
        return None;
    }
    let child = std::process::Command::new("/bin/sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    Some(child.id())
}

fn write_report(options: &Options, prompt: &str, grandchild_pid: Option<u32>) {
    let Some(report_path) = &options.report else {
        return;
    };
    let cwd = std::env::current_dir()
        .ok()
        .map(|path| path.display().to_string());
    let env_keys: Vec<String> = std::env::vars_os()
        .map(|(key, _)| key.to_string_lossy().into_owned())
        .collect();
    let mut peergent_env_keys: Vec<String> = env_keys
        .iter()
        .filter(|key| key.starts_with("PEERGENT_"))
        .cloned()
        .collect();
    peergent_env_keys.sort();
    let mut env_leak_keys: Vec<String> = env_keys
        .iter()
        .filter(|key| {
            let upper = key.to_ascii_uppercase();
            upper.starts_with("PEERGENT") || upper.starts_with("TENSORD")
        })
        .cloned()
        .collect();
    env_leak_keys.sort();
    let pid_info = options.pid_file.as_ref().map(|pid_path| {
        let value = json!({"parent": std::process::id(), "grandchild": grandchild_pid});
        write_json_atomic(pid_path, &value);
        value
    });
    let report = json!({
        "mode": options.mode,
        "prompt": prompt,
        "cwd": cwd,
        "tmpdir": std::env::var("TMPDIR").ok(),
        "pwd": std::env::var("PWD").ok(),
        "home": std::env::var("HOME").ok(),
        "peergent_env_keys": peergent_env_keys,
        "env_leak_keys": env_leak_keys,
        "pid": std::process::id(),
        "grandchild_pid": grandchild_pid,
        "pid_file": pid_info,
    });
    write_json_atomic(report_path, &report);
}

fn send_chunk(
    cx: &ConnectionTo<agent_client_protocol::Client>,
    session_id: &SessionId,
    text: impl Into<String>,
) -> Result<()> {
    cx.send_notification(SessionNotification::new(
        session_id.clone(),
        SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            text.into(),
        )))),
    ))
}

async fn handle_prompt(
    options: Arc<Options>,
    request: PromptRequest,
    responder: Responder<PromptResponse>,
    cx: ConnectionTo<agent_client_protocol::Client>,
) -> Result<()> {
    let session_id = request.session_id.clone();
    let prompt = prompt_text(&request);
    let grandchild_pid = if matches!(options.mode.as_str(), "hang" | "ignore_term_hang" | "gate") {
        spawn_grandchild(&options)
    } else {
        None
    };
    write_report(&options, &prompt, grandchild_pid);

    match options.mode.as_str() {
        "ok" => {
            send_chunk(&cx, &session_id, "Hello ")?;
            cx.send_notification(SessionNotification::new(
                session_id.clone(),
                SessionUpdate::ToolCall(
                    ToolCall::new(ToolCallId::new("call_ok"), "Run check").kind(ToolKind::Execute),
                ),
            ))?;
            cx.send_notification(SessionNotification::new(
                session_id.clone(),
                SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(
                    ToolCallId::new("call_ok"),
                    ToolCallUpdateFields::new().status(ToolCallStatus::Completed),
                )),
            ))?;
            cx.send_notification(SessionNotification::new(
                session_id.clone(),
                SessionUpdate::AgentThoughtChunk(ContentChunk::new(ContentBlock::Text(
                    TextContent::new("hidden reasoning"),
                ))),
            ))?;
            send_chunk(&cx, &session_id, "from mock")?;
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
        "empty_end_turn" => responder.respond(PromptResponse::new(StopReason::EndTurn)),
        "secret_reply" => {
            send_chunk(&cx, &session_id, format!("sk-{}", "a".repeat(32)))?;
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
        "flood" => {
            for _ in 0..400 {
                cx.send_notification(SessionNotification::new(
                    session_id.clone(),
                    SessionUpdate::AgentThoughtChunk(ContentChunk::new(ContentBlock::Text(
                        TextContent::new("x".repeat(32 * 1024)),
                    ))),
                ))?;
            }
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
        "refusal" => {
            send_chunk(&cx, &session_id, "partial answer")?;
            responder.respond(PromptResponse::new(StopReason::Refusal))
        }
        "max_tokens" => responder.respond(PromptResponse::new(StopReason::MaxTokens)),
        "huge" => {
            for _ in 0..170 {
                send_chunk(&cx, &session_id, "é".repeat(100))?;
            }
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
        "auth_required" => {
            let err = Error::new(
                agent_client_protocol::ErrorCode::AUTH_REQUIRED,
                "please log in first",
            );
            responder.respond_with_error(err)
        }
        "crash" => {
            eprintln!("boom-stderr-marker \u{001b}[31mred\u{202e}");
            std::process::exit(3);
        }
        "early_close" => {
            std::process::exit(0);
        }
        "permission" | "permission_no_title" | "permission_allow_only" => {
            send_permission_mode(&options, &session_id, &cx, responder)
        }
        "fs" => {
            send_chunk(&cx, &session_id, "checking fs")?;
            let notify = cx.clone();
            let session_for_cb = session_id.clone();
            cx.send_request(ReadTextFileRequest::new(session_id, "/etc/passwd"))
                .on_receiving_result(move |result| {
                    let notify = notify.clone();
                    let session_for_cb = session_for_cb.clone();
                    async move {
                        let marker = match result {
                            Ok(_) => "fs-allowed",
                            Err(_) => "fs-error",
                        };
                        send_chunk(&notify, &session_for_cb, marker)?;
                        responder.respond(PromptResponse::new(StopReason::EndTurn))
                    }
                })
        }
        "gate" => {
            if let Some(gate) = &options.gate_file {
                for _ in 0..3000 {
                    if fs::metadata(gate).is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            send_chunk(&cx, &session_id, "Gated reply")?;
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
        "ignore_term_hang" => {
            // Installing a signal stream replaces the default terminating disposition;
            // the handler then never answers so the client must escalate to SIGKILL.
            std::future::pending::<()>().await;
            Ok(())
        }
        "hang" => {
            std::future::pending::<()>().await;
            Ok(())
        }
        other => {
            send_chunk(&cx, &session_id, format!("unknown mode {other}"))?;
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
    }
}

fn send_permission_mode(
    options: &Options,
    session_id: &SessionId,
    cx: &ConnectionTo<agent_client_protocol::Client>,
    responder: Responder<PromptResponse>,
) -> Result<()> {
    let notify = cx.clone();
    let session_for_cb = session_id.clone();
    let mode = options.mode.as_str();
    send_chunk(cx, session_id, "Need permission")?;

    let (tool_call, request_options) = match mode {
        "permission" => (
            ToolCallUpdate::new(
                ToolCallId::new("call_1"),
                ToolCallUpdateFields::new()
                    .title("Run a shell command")
                    .kind(ToolKind::Execute),
            ),
            vec![
                PermissionOption::new("allow", "Allow once", PermissionOptionKind::AllowOnce),
                PermissionOption::new("deny", "Deny once", PermissionOptionKind::RejectOnce),
            ],
        ),
        "permission_no_title" => {
            // Seed the client's tool cache, then ask without a title/kind.
            cx.send_notification(SessionNotification::new(
                session_id.clone(),
                SessionUpdate::ToolCall(
                    ToolCall::new(ToolCallId::new("call_cached"), "Cached tool title")
                        .kind(ToolKind::Execute),
                ),
            ))?;
            (
                ToolCallUpdate::new(ToolCallId::new("call_cached"), ToolCallUpdateFields::new()),
                vec![
                    PermissionOption::new("allow", "Allow", PermissionOptionKind::AllowOnce),
                    PermissionOption::new("reject", "Reject", PermissionOptionKind::RejectOnce),
                ],
            )
        }
        _ => (
            ToolCallUpdate::new(
                ToolCallId::new("call_allow_only"),
                ToolCallUpdateFields::new().title("Allow-only tool"),
            ),
            vec![PermissionOption::new(
                "allow",
                "Allow once",
                PermissionOptionKind::AllowOnce,
            )],
        ),
    };

    cx.send_request(RequestPermissionRequest::new(
        session_id.clone(),
        tool_call,
        request_options,
    ))
    .on_receiving_result(move |result| {
        let notify = notify.clone();
        let session_for_cb = session_for_cb.clone();
        async move {
            let marker = match result {
                Ok(response) => match response.outcome {
                    RequestPermissionOutcome::Selected(selected) => {
                        format!("Permission: selected:{}", selected.option_id.0)
                    }
                    RequestPermissionOutcome::Cancelled => "Permission: cancelled".to_string(),
                    _ => "Permission: other".to_string(),
                },
                Err(err) => format!("Permission: error: {err}"),
            };
            send_chunk(&notify, &session_for_cb, marker)?;
            responder.respond(PromptResponse::new(StopReason::EndTurn))
        }
    })
}

fn run_raw(options: Options) -> std::io::Result<()> {
    use std::io::{BufRead, Write};

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = std::io::stdout();
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let request: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
    let id = request.get("id").cloned().unwrap_or(json!(0));

    match options.mode.as_str() {
        "raw_bad_version" => {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"protocolVersion": options.raw_version, "agentCapabilities": {}}
            });
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
        "raw_garbage" => {
            writeln!(stdout, "this is definitely not json")?;
            stdout.flush()?;
        }
        _ => {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"protocolVersion": 1, "agentCapabilities": {}, "authMethods": []}
            });
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
            // Then emit one giant line without a newline to trip the frame cap.
            let block = vec![b'x'; 64 * 1024];
            for _ in 0..64 {
                if stdout.write_all(&block).is_err() {
                    return Ok(());
                }
            }
            let _ = stdout.flush();
        }
    }

    // Stay alive until the client closes stdin or kills us.
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    Ok(())
}
