//! Test-only helper that runs the production sandboxed `AcpRuntime::new`
//! (opencode preset) in a child process with a controlled PATH/auth/relay.

use std::{path::PathBuf, time::Duration};

use peergent_acp::{AcpAgentSpec, AcpDraftRequest, AcpRuntime};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut auth_path: Option<PathBuf> = None;
    let mut relay_binary: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 20;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--auth-path" => {
                auth_path = args.get(index + 1).map(PathBuf::from);
                index += 2;
            }
            "--relay-binary" => {
                relay_binary = args.get(index + 1).map(PathBuf::from);
                index += 2;
            }
            "--timeout-secs" => {
                timeout_secs = args
                    .get(index + 1)
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| (1..=60).contains(value))
                    .unwrap_or(20);
                index += 2;
            }
            _ => index += 1,
        }
    }
    let Some(auth_path) = auth_path else {
        return std::process::ExitCode::from(2);
    };
    let Some(relay_binary) = relay_binary else {
        return std::process::ExitCode::from(2);
    };
    let spec = AcpAgentSpec::preset("opencode").expect("preset");
    let runtime = AcpRuntime::new(spec)
        .with_timeout(Duration::from_secs(timeout_secs))
        .with_allowed_hosts(Vec::new())
        .with_auth_providers(vec!["opencode-go".to_string()])
        .with_auth_path(auth_path)
        .with_relay_binary(relay_binary);
    let report = runtime
        .run(&AcpDraftRequest {
            task: "sandbox probe task",
            peer_message: "sandbox probe peer",
            context: None,
            inbound_flags: &[],
        })
        .await;
    let summary = match report.outcome {
        Ok(output) => json!({
            "ok": true,
            "reply": match output.draft {
                peergent_acp::AcpDraftText::Reply(text) => Some(text),
                peergent_acp::AcpDraftText::NoReply => None,
            },
            "backend": report.backend,
            "egress_events": report.egress.events.len(),
        }),
        Err(err) => json!({
            "ok": false,
            "error_code": err.code(),
            "error": err.to_string(),
            "backend": report.backend,
        }),
    };
    println!("{summary}");
    std::process::ExitCode::SUCCESS
}
