//! Test-only helper: runs one ACP drafting turn in a child process so tests can prove
//! end-to-end that `PEERGENT_*` variables present in this process's environment never
//! reach the spawned harness.

use std::time::Duration;

use peergent_acp::{AcpAgentSpec, AcpDraftRequest, AcpRuntime};

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let mut agent_bin = String::new();
    let mut report = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--agent-bin" => agent_bin = args.next().unwrap_or_default(),
            "--report" => report = args.next().unwrap_or_default(),
            _ => {}
        }
    }
    let spec = AcpAgentSpec::new(
        "custom",
        agent_bin,
        ["--mode", "ok", "--report", report.as_str()],
    );
    let runtime = AcpRuntime::new(spec).with_timeout(Duration::from_secs(10));
    let report = runtime
        .run(&AcpDraftRequest {
            task: "probe task",
            peer_message: "probe peer",
            context: None,
            inbound_flags: &[],
        })
        .await;
    match report.outcome {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("probe failed: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
