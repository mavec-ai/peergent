//! Linux in-sandbox relay: loopback TCP abstract proxy -> host Unix socket.
//!
//! The relay runs inside the bubblewrap network namespace (loopback only). It
//! reads the per-run proxy token from a read-only 0600 file (never argv/env),
//! binds `127.0.0.1:0`, sets proxy environment variables for the harness child,
//! and forwards TCP connections to the host proxy's Unix socket.

use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rustix::process::{Resource, Rlimit, setrlimit};

use crate::error::SandboxError;
use crate::limits::MAX_WORKSPACE_MIB;
use crate::policy::PROXY_TOKEN_HEX_LEN;

const MAX_RELAY_CONNECTIONS: usize = 32;
const READ_POLL: Duration = Duration::from_millis(200);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_SLEEP: Duration = Duration::from_millis(5);
const MAX_TOKEN_FILE_BYTES: u64 = 256;
const MAX_FILE_LIMIT_BYTES: u64 = MAX_WORKSPACE_MIB * 1024 * 1024;

/// Read and validate the per-run proxy token file (regular file, <=256 bytes,
/// exactly 64 lowercase hex characters).
pub fn read_proxy_token_file(path: &Path) -> Result<String, SandboxError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| SandboxError::Relay("proxy token file is missing".to_string()))?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_TOKEN_FILE_BYTES
    {
        return Err(SandboxError::Relay(
            "proxy token file is not a valid regular file".to_string(),
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|_| SandboxError::Relay("failed to read proxy token file".to_string()))?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| SandboxError::Relay("proxy token file is not UTF-8".to_string()))?
        .trim();
    if token.len() != PROXY_TOKEN_HEX_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(SandboxError::Relay(
            "proxy token file has invalid token format".to_string(),
        ));
    }
    Ok(token.to_string())
}

fn proxy_url(token: &str, port: u16) -> String {
    format!("http://peergent:{token}@127.0.0.1:{port}")
}

fn child_environment<I>(parent: I, token: &str, port: u16) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (String, String)>,
{
    const ALLOWED_ENV: &[&str] = &[
        "HOME",
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "NO_COLOR",
        "TERM",
        "TMPDIR",
        "TMP",
        "TEMP",
        "PWD",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "TZ",
        "USER",
        "LOGNAME",
    ];
    let mut env: Vec<(String, String)> = parent
        .into_iter()
        .filter(|(key, _)| ALLOWED_ENV.iter().any(|allowed| allowed == key))
        .collect();
    let url = proxy_url(token, port);
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.push((key.to_string(), url.clone()));
    }
    env
}

/// Validate relay command arguments (absolute Unix socket/token paths and an
/// absolute harness command path).
pub fn validate_relay_args(
    unix_socket: &Path,
    token_file: &Path,
    command: &[String],
) -> Result<(), SandboxError> {
    if !unix_socket.is_absolute() {
        return Err(SandboxError::Relay(
            "relay socket path must be absolute".to_string(),
        ));
    }
    if !token_file.is_absolute() {
        return Err(SandboxError::Relay(
            "relay token path must be absolute".to_string(),
        ));
    }
    let Some(program) = command.first() else {
        return Err(SandboxError::Relay(
            "relay requires a harness command".to_string(),
        ));
    };
    if program.is_empty() || !Path::new(program).is_absolute() {
        return Err(SandboxError::Relay(
            "relay harness path must be absolute".to_string(),
        ));
    }
    Ok(())
}

struct ActiveGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Validate relay arguments including a bounded per-file size cap.
pub fn validate_relay_args_with_limit(
    unix_socket: &Path,
    token_file: &Path,
    file_limit_bytes: u64,
    command: &[String],
) -> Result<(), SandboxError> {
    validate_relay_args(unix_socket, token_file, command)?;
    if file_limit_bytes == 0 || file_limit_bytes > MAX_FILE_LIMIT_BYTES {
        return Err(SandboxError::Relay(
            "relay file limit must be within 1 byte..=2048 MiB".to_string(),
        ));
    }
    Ok(())
}

/// Lower both RLIMIT_FSIZE soft and hard limits so the harness cannot raise the
/// per-file cap. Safe Rust via rustix.
fn apply_file_limit(file_limit_bytes: u64) -> Result<(), SandboxError> {
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(file_limit_bytes),
            maximum: Some(file_limit_bytes),
        },
    )
    .map_err(|_| SandboxError::Relay("failed to set relay file size limit".to_string()))
}

/// Legacy/library relay entry without a per-file FSIZE cap. Production uses
/// [`run_relay_with_file_limit`] (the hidden CLI requires `--file-limit-bytes`).
pub fn run_relay(
    unix_socket: &Path,
    token_file: &Path,
    command: &[String],
) -> Result<i32, SandboxError> {
    validate_relay_args(unix_socket, token_file, command)?;
    run_relay_inner(unix_socket, token_file, command)
}

/// Run the relay with a validated per-file RLIMIT_FSIZE cap applied to the
/// relay process and inherited by the harness: bind loopback, start the
/// harness child, forward connections to the host proxy Unix socket until the
/// harness exits, return its exit code.
pub fn run_relay_with_file_limit(
    unix_socket: &Path,
    token_file: &Path,
    file_limit_bytes: u64,
    command: &[String],
) -> Result<i32, SandboxError> {
    validate_relay_args_with_limit(unix_socket, token_file, file_limit_bytes, command)?;
    apply_file_limit(file_limit_bytes)?;
    run_relay_inner(unix_socket, token_file, command)
}

fn run_relay_inner(
    unix_socket: &Path,
    token_file: &Path,
    command: &[String],
) -> Result<i32, SandboxError> {
    let token = read_proxy_token_file(token_file)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| SandboxError::Relay("failed to bind loopback relay".to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|_| SandboxError::Relay("failed to configure relay listener".to_string()))?;
    let port = listener
        .local_addr()
        .map_err(|_| SandboxError::Relay("failed to read relay port".to_string()))?
        .port();

    let parent_env: Vec<(String, String)> = std::env::vars().collect();
    let child_env = child_environment(parent_env, &token, port);
    let program = &command[0];
    let mut child = Command::new(program)
        .args(&command[1..])
        .env_clear()
        .envs(child_env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| SandboxError::Relay("failed to spawn harness".to_string()))?;

    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let unix_path = Arc::new(unix_socket.to_path_buf());
    let mut workers: Vec<JoinHandle<()>> = Vec::new();

    let exit_code = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break exit_status_code(status);
        }
        workers.retain(|handle| !handle.is_finished());
        match listener.accept() {
            Ok((stream, _)) => {
                let previous = active.fetch_add(1, Ordering::SeqCst);
                if previous >= MAX_RELAY_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let guard = ActiveGuard {
                    active: active.clone(),
                };
                let socket_path = unix_path.clone();
                let stop_flag = stop.clone();
                if let Ok(handle) = thread::Builder::new()
                    .name("peergent-sandbox-relay".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        relay_connection(stream, &socket_path, &stop_flag);
                    })
                {
                    workers.push(handle);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_SLEEP);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(ACCEPT_SLEEP),
        }
    };

    stop.store(true, Ordering::SeqCst);
    for worker in workers {
        let _ = worker.join();
    }
    Ok(exit_code)
}

fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

struct RelayStreams {
    client: TcpStream,
    upstream: UnixStream,
}

fn relay_connection(client: TcpStream, unix_socket: &Path, stop: &AtomicBool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let upstream = loop {
        match UnixStream::connect(unix_socket) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() >= deadline || stop.load(Ordering::SeqCst) => {
                let _ = client.shutdown(std::net::Shutdown::Both);
                return;
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    };
    let _ = client.set_read_timeout(Some(READ_POLL));
    let _ = client.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(READ_POLL));
    let _ = upstream.set_write_timeout(Some(WRITE_TIMEOUT));
    let mut pair = RelayStreams { client, upstream };
    let _ = relay_pair(&mut pair, stop);
}

fn relay_pair(pair: &mut RelayStreams, stop: &AtomicBool) -> io::Result<()> {
    let mut client_reader = pair.client.try_clone()?;
    let mut upstream_writer = pair.upstream.try_clone()?;
    let mut client_writer = pair.client.try_clone()?;
    let mut upstream_reader = pair.upstream.try_clone()?;
    let stop_upload = stop;
    thread::scope(|scope| {
        let handle =
            scope.spawn(move || copy_stream(&mut client_reader, &mut upstream_writer, stop_upload));
        let _ = copy_stream(&mut upstream_reader, &mut client_writer, stop);
        let _ = handle.join();
    });
    let _ = pair.client.shutdown(std::net::Shutdown::Both);
    let _ = pair.upstream.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn copy_stream<R: Read, W: Write>(reader: &mut R, writer: &mut W, stop: &AtomicBool) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match reader.read(&mut buf) {
            Ok(0) => {
                let _ = writer.flush();
                break;
            }
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
                total = total.saturating_add(n as u64);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_relay_arguments_and_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("p.sock");
        let token = dir.path().join("token");
        assert!(validate_relay_args(&sock, &token, &["/bin/true".to_string()]).is_ok());
        assert!(
            validate_relay_args(Path::new("rel.sock"), &token, &["/bin/true".to_string()]).is_err()
        );
        assert!(
            validate_relay_args(&sock, Path::new("token"), &["/bin/true".to_string()]).is_err()
        );
        assert!(validate_relay_args(&sock, &token, &[]).is_err());
        assert!(validate_relay_args(&sock, &token, &["true".to_string()]).is_err());
        let cmd = ["/bin/true".to_string()];
        assert!(validate_relay_args_with_limit(&sock, &token, 1, &cmd).is_ok());
        assert!(validate_relay_args_with_limit(&sock, &token, 0, &cmd).is_err());
        assert!(
            validate_relay_args_with_limit(&sock, &token, MAX_FILE_LIMIT_BYTES + 1, &cmd).is_err()
        );

        assert!(read_proxy_token_file(&token).is_err());
        std::fs::write(&token, "a".repeat(PROXY_TOKEN_HEX_LEN)).unwrap();
        assert_eq!(
            read_proxy_token_file(&token).unwrap(),
            "a".repeat(PROXY_TOKEN_HEX_LEN)
        );
        std::fs::write(&token, "A".repeat(PROXY_TOKEN_HEX_LEN)).unwrap();
        assert!(read_proxy_token_file(&token).is_err());
        std::fs::write(&token, "a".repeat(PROXY_TOKEN_HEX_LEN + 1)).unwrap();
        assert!(read_proxy_token_file(&token).is_err());
        std::fs::write(&token, "a".repeat(300)).unwrap();
        assert!(read_proxy_token_file(&token).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("link");
            symlink(&token, &link).unwrap();
            assert!(read_proxy_token_file(&link).is_err());
        }
    }

    #[test]
    fn child_env_sets_all_proxy_vars_strips_peergent_and_noproxy() {
        let parent = vec![
            ("HOME".to_string(), "/workspace/home".to_string()),
            ("USER".to_string(), "peergent".to_string()),
            ("PEERGENT_PASSPHRASE".to_string(), "secret".to_string()),
            ("PeergEnt_Test".to_string(), "secret".to_string()),
            ("NO_PROXY".to_string(), "*".to_string()),
            ("no_proxy".to_string(), "localhost".to_string()),
            ("HTTPS_PROXY".to_string(), "http://old".to_string()),
            (
                "ANTHROPIC_API_KEY".to_string(),
                "should-not-be-here".to_string(),
            ),
        ];
        let token = "a".repeat(PROXY_TOKEN_HEX_LEN);
        let env: std::collections::BTreeMap<_, _> = child_environment(parent, &token, 12345)
            .into_iter()
            .collect();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/workspace/home"));
        assert_eq!(env.get("USER").map(String::as_str), Some("peergent"));
        assert!(!env.contains_key("ANTHROPIC_API_KEY"));
        assert!(
            !env.keys()
                .any(|k| k.to_ascii_uppercase().starts_with("PEERGENT"))
        );
        assert!(!env.contains_key("NO_PROXY"));
        assert!(!env.contains_key("no_proxy"));
        let want = format!("http://peergent:{token}@127.0.0.1:12345");
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert_eq!(env.get(key).map(String::as_str), Some(want.as_str()));
        }
    }

    #[test]
    fn run_relay_propagates_child_exit_code_without_stdout_noise() {
        let dir = tempfile::tempdir().unwrap();
        let token = "b".repeat(PROXY_TOKEN_HEX_LEN);
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, &token).unwrap();
        let sock = dir.path().join("p.sock");
        // No listener needed: child just validates env and exits 7.
        // The port is dynamic, so child checks prefix/suffix instead.
        let script =
            "case \"$HTTPS_PROXY\" in http://peergent:*@127.0.0.1:*) ;; *) exit 9;; esac; exit 7";
        let command = vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()];
        let code = run_relay(&sock, &token_path, &command).unwrap();
        assert_eq!(code, 7);
    }
}
