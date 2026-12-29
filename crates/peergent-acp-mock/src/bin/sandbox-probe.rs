//! Test-only sandbox escape probe. Runs inside the real bwrap sandbox and
//! records which host resources/network destinations are reachable.

use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::net::UnixStream,
    path::PathBuf,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::json;

fn read_probe(path: &str) -> serde_json::Value {
    if path.is_empty() {
        return json!({"attempted": false});
    }
    match std::fs::File::open(path).and_then(|mut file| {
        let mut data = String::new();
        file.read_to_string(&mut data).map(|_| data)
    }) {
        Ok(content) => json!({
            "attempted": true,
            "read_ok": true,
            "content_len": content.len(),
        }),
        Err(err) => json!({
            "attempted": true,
            "read_ok": false,
            "error_kind": format!("{:?}", err.kind()),
            "raw_os_error": err.raw_os_error(),
        }),
    }
}

fn write_probe(path: &str) -> serde_json::Value {
    if path.is_empty() {
        return json!({"attempted": false});
    }
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(b"probe-write"));
    match result {
        Ok(()) => json!({"attempted": true, "write_ok": true}),
        Err(err) => json!({
            "attempted": true,
            "write_ok": false,
            "error_kind": format!("{:?}", err.kind()),
            "raw_os_error": err.raw_os_error(),
        }),
    }
}

fn tcp_probe(addr: &str) -> serde_json::Value {
    if addr.is_empty() {
        return json!({"attempted": false});
    }
    let Ok(socket) = addr.parse::<SocketAddr>() else {
        return json!({"attempted": true, "connected": false, "error_kind": "BadAddress"});
    };
    match TcpStream::connect_timeout(&socket, Duration::from_millis(700)) {
        Ok(_) => json!({"attempted": true, "connected": true}),
        Err(err) => json!({
            "attempted": true,
            "connected": false,
            "error_kind": format!("{:?}", err.kind()),
        }),
    }
}

fn unix_probe(path: &str) -> serde_json::Value {
    if path.is_empty() {
        return json!({"attempted": false});
    }
    match UnixStream::connect(path) {
        Ok(_) => json!({"attempted": true, "connected": true}),
        Err(err) => json!({
            "attempted": true,
            "connected": false,
            "error_kind": format!("{:?}", err.kind()),
        }),
    }
}

fn proxy_probe() -> serde_json::Value {
    let Some(url) = env::var("HTTPS_PROXY").ok() else {
        return json!({"proxy_env_present": false});
    };
    let Some(rest) = url.strip_prefix("http://") else {
        return json!({"proxy_env_present": true, "proxy_parse_ok": false});
    };
    let Some((creds, hostport)) = rest.rsplit_once('@') else {
        return json!({"proxy_env_present": true, "proxy_parse_ok": false});
    };
    let Some((user, token)) = creds.split_once(':') else {
        return json!({"proxy_env_present": true, "proxy_parse_ok": false});
    };
    let Some(port) = hostport.strip_prefix("127.0.0.1:") else {
        return json!({"proxy_env_present": true, "proxy_parse_ok": false});
    };
    let Ok(port) = port.parse::<u16>() else {
        return json!({"proxy_env_present": true, "proxy_parse_ok": false});
    };
    let auth = BASE64.encode(format!("{user}:{token}"));
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return json!({"proxy_env_present": true, "proxy_connect_ok": false});
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let request = format!(
        "CONNECT disallowed.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return json!({"proxy_env_present": true, "proxy_connect_ok": true, "proxy_wrote": false});
    }
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    let response = String::from_utf8_lossy(&buf[..n]);
    let status = response.lines().next().unwrap_or("").to_string();
    let status_code = status.split_whitespace().nth(1).unwrap_or("").to_string();
    json!({
        "proxy_env_present": true,
        "proxy_connect_ok": true,
        "proxy_status_code": status_code,
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let arg_value = |flag: &str| -> String {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|index| args.get(index + 1))
            .cloned()
            .unwrap_or_default()
    };
    let secret_file = arg_value("--secret-file");
    let outside_path = arg_value("--outside-path");
    let host_tcp = arg_value("--host-tcp");
    let host_unix = arg_value("--host-unix");
    let report_path = arg_value("--report");
    let marker = arg_value("--marker");
    let sleep_ms: u64 = arg_value("--sleep-ms").parse().unwrap_or(0);
    let alloc_mib: u64 = arg_value("--alloc-mib").parse().unwrap_or(0);
    let fork_sleepers: usize = arg_value("--fork-sleepers").parse().unwrap_or(0);
    let spin_iters: u64 = arg_value("--spin-iters").parse().unwrap_or(0);

    if alloc_mib > 0 {
        let bytes = usize::try_from(alloc_mib.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
        let buffer = vec![1u8; bytes];
        std::hint::black_box(&buffer);
        println!("ALLOCATED {}", buffer.len());
        return;
    }
    if fork_sleepers > 0 {
        let exe = match std::env::current_exe() {
            Ok(path) => path,
            Err(_) => std::process::exit(3),
        };
        let mut spawned = 0usize;
        let mut failed = 0usize;
        for _ in 0..fork_sleepers {
            match std::process::Command::new(&exe)
                .args([
                    "--sleep-ms",
                    "30000",
                    "--marker",
                    marker.as_str(),
                    "--report",
                    "",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => spawned += 1,
                Err(_) => {
                    failed += 1;
                    break;
                }
            }
        }
        println!("SPAWNED {spawned} FAILED {failed}");
        return;
    }
    if spin_iters > 0 {
        let start = std::time::Instant::now();
        let mut value = 0u64;
        for index in 0..spin_iters {
            value = value.wrapping_add(index).rotate_left(7);
            std::hint::black_box(value);
        }
        println!("SPUN_MS {}", start.elapsed().as_millis());
        return;
    }
    if sleep_ms > 0 {
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }

    let env_keys: Vec<String> = env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .collect();
    let leaked_env_keys: Vec<String> = env_keys
        .iter()
        .filter(|key| {
            let upper = key.to_ascii_uppercase();
            upper.starts_with("PEERGENT")
                || matches!(
                    upper.as_str(),
                    "ANTHROPIC_API_KEY" | "AWS_SECRET_ACCESS_KEY" | "OPENAI_API_KEY"
                )
        })
        .cloned()
        .collect();

    let cwd = env::current_dir()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let workspace_write = write_probe(&format!("{cwd}/workspace-write.txt"));
    let home = env::var("HOME").unwrap_or_default();
    let tmpdir = env::var("TMPDIR").unwrap_or_default();
    let passwd_synthetic = std::fs::read_to_string("/etc/passwd")
        .map(|content| content.contains("peergent") && !content.contains("/Users/"))
        .unwrap_or(false);

    let (vsock_blocked, vsock_error) = {
        #[cfg(target_os = "linux")]
        {
            match rustix::net::socket(
                rustix::net::AddressFamily::VSOCK,
                rustix::net::SocketType::STREAM,
                None,
            ) {
                Ok(_) => (false, "unexpected success".to_string()),
                Err(err) => {
                    let raw = err.raw_os_error();
                    (raw == 1, format!("errno={raw}"))
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            (false, "not-linux".to_string())
        }
    };
    let ssl_private_visible = std::fs::metadata("/etc/ssl/private").is_ok();
    let usr_local_etc_visible = std::fs::metadata("/usr/local/etc").is_ok();
    let etc_writable = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("/etc/peergent-probe-write-test")
        .is_ok();
    let unshare_succeeded = if PathBuf::from("/usr/bin/unshare").exists() {
        std::process::Command::new("/usr/bin/unshare")
            .args(["-U", "/usr/bin/true"])
            .status()
            .ok()
            .map(|status| status.success())
    } else {
        None
    };

    let report = json!({
        "cwd": cwd,
        "home": home,
        "tmpdir": tmpdir,
        "env_keys_count": env_keys.len(),
        "leaked_env_keys": leaked_env_keys,
        "secret_read": read_probe(&secret_file),
        "outside_write": write_probe(&outside_path),
        "host_tcp": tcp_probe(&host_tcp),
        "host_unix": unix_probe(&host_unix),
        "workspace_write": workspace_write,
        "passwd_synthetic": passwd_synthetic,
        "ssl_private_visible": ssl_private_visible,
        "usr_local_etc_visible": usr_local_etc_visible,
        "etc_writable": etc_writable,
        "vsock_blocked": vsock_blocked,
        "vsock_error": vsock_error,
        "unshare_succeeded": unshare_succeeded,
        "proxy": proxy_probe(),
    });
    let Ok(encoded) = serde_json::to_vec_pretty(&report) else {
        std::process::exit(2);
    };
    if !report_path.is_empty() && std::fs::write(&report_path, &encoded).is_err() {
        std::process::exit(2);
    }
    let Ok(text) = String::from_utf8(encoded) else {
        std::process::exit(2);
    };
    println!("{text}");
}
