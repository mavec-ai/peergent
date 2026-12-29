//! Test-only relay binary mirroring the production hidden CLI subcommand.

use std::path::PathBuf;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut unix_socket: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut file_limit_bytes: Option<u64> = None;
    let mut command: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--unix-socket" => {
                unix_socket = args.get(index + 1).map(PathBuf::from);
                index += 2;
            }
            "--token-file" => {
                token_file = args.get(index + 1).map(PathBuf::from);
                index += 2;
            }
            "--file-limit-bytes" => {
                file_limit_bytes = args.get(index + 1).and_then(|value| value.parse().ok());
                index += 2;
            }
            "--" => {
                command = args[index + 1..].to_vec();
                break;
            }
            _ => index += 1,
        }
    }
    let (Some(unix_socket), Some(token_file), Some(file_limit_bytes)) =
        (unix_socket, token_file, file_limit_bytes)
    else {
        eprintln!("test-sandbox-relay: missing arguments");
        return std::process::ExitCode::from(1);
    };
    match peergent_sandbox::run_relay_with_file_limit(
        &unix_socket,
        &token_file,
        file_limit_bytes,
        &command,
    ) {
        Ok(code) => std::process::ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("test-sandbox-relay: {} ({err})", err.code());
            std::process::ExitCode::from(1)
        }
    }
}
