use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_peergent")
}

fn web_command(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(bin());
    command
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .stdin(Stdio::null())
        .env("PEERGENT_PASSPHRASE", "web-cli-test-passphrase")
        .env_remove("PEERGENT_BROWSER")
        .env_remove("BROWSER");
    command.output().expect("failed to run peergent")
}

#[test]
fn web_requires_interactive_stdin_before_opening_daemon_or_binding() {
    let temp = tempfile::tempdir().unwrap();
    // Deliberately no data dir init: the TTY gate must fire first.
    let output = web_command(temp.path(), &["web", "--bind", "127.0.0.1:0"]);
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.is_empty(),
        "stdout must not contain a token: {stdout}"
    );
    assert!(
        stderr.contains("requires an interactive terminal"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("bootstrap="));
    assert!(!stdout.contains("bootstrap="));
    assert!(!stderr.contains("not initialized"), "stderr: {stderr}");
}

#[test]
fn web_rejects_non_loopback_bind_before_printing_any_link() {
    let temp = tempfile::tempdir().unwrap();
    for bind in [
        "0.0.0.0:7778",
        "[::]:7778",
        "192.168.1.20:7778",
        "127.0.0.2:7778",
    ] {
        let output = web_command(temp.path(), &["web", "--bind", bind]);
        assert!(
            !output.status.success(),
            "bind {bind} unexpectedly accepted"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.is_empty(), "stdout: {stdout}");
        assert!(
            stderr.contains("--bind must be loopback 127.0.0.1 or ::1"),
            "stderr: {stderr}"
        );
        assert!(!stdout.contains("bootstrap="));
        assert!(!stderr.contains("bootstrap="));
    }
}

#[test]
fn web_rejects_invalid_public_urls_before_printing_any_link() {
    let temp = tempfile::tempdir().unwrap();
    for url in [
        "http://peergent.example",
        "https://user:pass@peergent.example",
        "https://peergent.example/subpath",
        "https://peergent.example/?x=1",
        "https://peergent.example/#frag",
        "not-a-url",
    ] {
        let output = web_command(
            temp.path(),
            &["web", "--bind", "127.0.0.1:0", "--public-url", url],
        );
        assert!(
            !output.status.success(),
            "public url {url} unexpectedly accepted"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.is_empty(), "stdout: {stdout}");
        assert!(stderr.contains("--public-url"), "stderr: {stderr}");
        assert!(!stderr.contains("bootstrap="));
    }
}

#[test]
fn web_help_documents_loopback_bind_and_public_url_without_open_flag() {
    let output = Command::new(bin())
        .args(["web", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--bind"));
    assert!(stdout.contains("127.0.0.1:7778"));
    assert!(stdout.contains("--public-url"));
    assert!(stdout.contains("loopback"));
    assert!(!stdout.contains("--open"));
}
