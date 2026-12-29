//! Linux bubblewrap backend, probe diagnostics, and seccomp filter loading.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use rustix::{
    io::{FdFlags, fcntl_setfd},
    process::{getgid, getuid},
};

use crate::{
    SandboxConfig, SandboxDiagnostics, SandboxError, SandboxLaunch, SeccompArch,
    seccomp::seccomp_filter_bytes_for,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DIAGNOSTIC_OUTPUT_BYTES: usize = 4096;
const WORKSPACE_GUEST: &str = "/workspace";
const CONTROL_GUEST: &str = "/run/peergent-proxy";
const HARNESS_GUEST: &str = "/run/peergent/harness";
const RELAY_GUEST: &str = "/run/peergent/relay";

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_private_dir(path: &Path) -> Result<(), SandboxError> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(path)
        .map_err(|_| SandboxError::Workspace("failed to create private directory".to_string()))
}

fn create_temp_dir(prefix: &str) -> Result<TempDirGuard, SandboxError> {
    let path = std::env::temp_dir().join(format!("{prefix}{}", uuid::Uuid::new_v4().simple()));
    make_private_dir(&path)?;
    Ok(TempDirGuard { path })
}

fn path_str(path: &Path) -> Result<String, SandboxError> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| SandboxError::InvalidConfig("path is not valid UTF-8".to_string()))
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn resolve_bwrap_from_path(path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("bwrap");
        if is_executable_file(&candidate)
            && let Ok(canonical) = fs::canonicalize(&candidate)
            && is_executable_file(&canonical)
        {
            return Some(canonical);
        }
    }
    None
}

fn resolve_bwrap() -> Option<PathBuf> {
    for fixed in ["/usr/bin/bwrap", "/bin/bwrap"] {
        let path = Path::new(fixed);
        if is_executable_file(path)
            && let Ok(canonical) = fs::canonicalize(path)
            && is_executable_file(&canonical)
        {
            return Some(canonical);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    resolve_bwrap_from_path(&path_var)
}

pub(crate) fn validate_elf_executable(path: &Path) -> Result<PathBuf, SandboxError> {
    let canonical = fs::canonicalize(path)
        .map_err(|_| SandboxError::InvalidConfig("harness executable is missing".to_string()))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|_| SandboxError::InvalidConfig("harness executable is unreadable".to_string()))?;
    if !metadata.is_file() {
        return Err(SandboxError::InvalidConfig(
            "harness executable must be a regular file".to_string(),
        ));
    }
    let mode = metadata.permissions().mode();
    if mode & 0o6000 != 0 {
        return Err(SandboxError::InvalidConfig(
            "harness executable must not be setuid/setgid".to_string(),
        ));
    }
    if mode & 0o111 == 0 {
        return Err(SandboxError::InvalidConfig(
            "harness executable is not executable".to_string(),
        ));
    }
    let mut file = File::open(&canonical)
        .map_err(|_| SandboxError::InvalidConfig("harness executable is unreadable".to_string()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| SandboxError::InvalidConfig("harness executable is truncated".to_string()))?;
    if &magic != b"\x7fELF" {
        return Err(SandboxError::InvalidConfig(
            "harness executable must be a native ELF binary (scripts are rejected)".to_string(),
        ));
    }
    Ok(canonical)
}

fn read_apparmor_restriction() -> Option<bool> {
    let raw = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").ok()?;
    match raw.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

enum BoundedRun {
    Exited {
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    TimedOut,
    SpawnFailed,
}

fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<BoundedRun, SandboxError> {
    let guard = create_temp_dir("peergent-probe-")?;
    let stdout_path = guard.path.join("stdout");
    let stderr_path = guard.path.join("stderr");
    let stdout_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stdout_path)
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe output".to_string()))?;
    let stderr_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stderr_path)
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe output".to_string()))?;
    let stdout_child = stdout_file
        .try_clone()
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe output".to_string()))?;
    let stderr_child = stderr_file
        .try_clone()
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe output".to_string()))?;
    let mut child = match Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_child))
        .stderr(Stdio::from(stderr_child))
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return Ok(BoundedRun::SpawnFailed),
    };
    drop(stdout_file);
    drop(stderr_file);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Some(status) = status else {
        return Ok(BoundedRun::TimedOut);
    };
    let read_capped = |path: &Path| -> Vec<u8> {
        let mut data = Vec::new();
        if let Ok(mut file) = File::open(path) {
            let _ = Read::by_ref(&mut file)
                .take(MAX_DIAGNOSTIC_OUTPUT_BYTES as u64)
                .read_to_end(&mut data);
        }
        data
    };
    Ok(BoundedRun::Exited {
        status,
        stdout: read_capped(&stdout_path),
        stderr: read_capped(&stderr_path),
    })
}

fn bwrap_version(bwrap: &Path) -> Option<String> {
    let args = vec!["--version".to_string()];
    let Ok(BoundedRun::Exited { status, stdout, .. }) = run_bounded(bwrap, &args, VERSION_TIMEOUT)
    else {
        return None;
    };
    if !status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&stdout);
    let first_line = text.lines().next().unwrap_or("").trim();
    let sanitized: String = first_line
        .chars()
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .take(80)
        .collect();
    if sanitized.is_empty() {
        None
    } else {
        Some(sanitized)
    }
}

fn bwrap_base_args(seccomp_fd: Option<i32>) -> Result<Vec<String>, SandboxError> {
    let mut args: Vec<String> = vec![
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--disable-userns",
        "--assert-userns-disabled",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/etc",
        "--dir",
        "/etc/ssl",
        "--dir",
        "/etc/pki",
        "--dir",
        "/etc/pki/tls",
        "--dir",
        "/usr",
        "--dir",
        "/run",
        "--dir",
        "/run/peergent",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    if !Path::new("/usr").is_dir() {
        return Err(SandboxError::BackendUnavailable(
            "system /usr directory is missing".to_string(),
        ));
    }
    // Bind only runtime subtrees needed by the ELF harness/runtime; never the
    // whole /usr tree (which includes /usr/local/etc and other host config).
    for runtime_dir in [
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/libexec",
        "/usr/share",
    ] {
        if Path::new(runtime_dir).exists() {
            args.extend(["--ro-bind", runtime_dir, runtime_dir].map(str::to_string));
        }
    }

    for dir in ["/bin", "/sbin", "/lib", "/lib64"] {
        let path = Path::new(dir);
        if !path.exists() {
            continue;
        }
        if let Ok(target) = fs::read_link(path) {
            let target_text = target.to_string_lossy();
            if target_text.starts_with("usr/") || target_text.starts_with("/usr/") {
                args.extend(["--symlink", target_text.as_ref(), dir].map(str::to_string));
                continue;
            }
        }
        args.extend(["--ro-bind", dir, dir].map(str::to_string));
    }

    // Bind only CA trust/config material and safe loader/locale files; never
    // the whole /etc/ssl or /etc/pki trees (which contain private key dirs).
    for host_path in [
        "/etc/ssl/certs",
        "/etc/ssl/cert.pem",
        "/etc/ssl/openssl.cnf",
        "/etc/ssl/openssl.cnf.d",
        "/etc/ca-certificates",
        "/etc/pki/ca-trust",
        "/etc/pki/tls/certs",
        "/etc/pki/tls/ca-bundle.crt",
        "/etc/pki/tls/openssl.cnf",
        "/etc/alternatives",
        "/etc/localtime",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
    ] {
        if Path::new(host_path).exists() {
            args.extend(["--ro-bind", host_path, host_path].map(str::to_string));
        }
    }

    if let Some(fd) = seccomp_fd {
        args.push("--seccomp".to_string());
        args.push(fd.to_string());
    }
    Ok(args)
}

fn prepare_seccomp_fd(dir: &Path) -> Result<(File, i32), SandboxError> {
    let arch = SeccompArch::current()?;
    let filter = seccomp_filter_bytes_for(arch)?;
    let path = dir.join("seccomp.bpf");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| SandboxError::Seccomp("failed to create seccomp filter file".to_string()))?;
    file.write_all(&filter)
        .map_err(|_| SandboxError::Seccomp("failed to write seccomp filter file".to_string()))?;
    drop(file);
    let opened = File::open(&path)
        .map_err(|_| SandboxError::Seccomp("failed to open seccomp filter file".to_string()))?;
    fcntl_setfd(&opened, FdFlags::empty()).map_err(|_| {
        SandboxError::Seccomp("failed to clear seccomp fd close-on-exec".to_string())
    })?;
    let fd = opened.as_raw_fd();
    Ok((opened, fd))
}

enum ProbeOutcome {
    Passed,
    Failed { stderr: String },
    TimedOut,
    SpawnFailed,
}

fn probe_bwrap(bwrap: &Path) -> Result<ProbeOutcome, SandboxError> {
    let arch = SeccompArch::current()?;
    let _ = seccomp_filter_bytes_for(arch)?;
    let guard = create_temp_dir("peergent-probe-")?;
    let (seccomp_file, seccomp_fd) = prepare_seccomp_fd(&guard.path)?;
    let mut args = bwrap_base_args(Some(seccomp_fd))?;
    args.extend(["--remount-ro", "/", "--", "/usr/bin/true"].map(str::to_string));
    let result = run_bounded(bwrap, &args, PROBE_TIMEOUT)?;
    drop(seccomp_file);
    match result {
        BoundedRun::Exited { status, stderr, .. } if status.success() => {
            let _ = stderr;
            Ok(ProbeOutcome::Passed)
        }
        BoundedRun::Exited { stderr, .. } => Ok(ProbeOutcome::Failed {
            stderr: String::from_utf8_lossy(&stderr).to_ascii_lowercase(),
        }),
        BoundedRun::TimedOut => Ok(ProbeOutcome::TimedOut),
        BoundedRun::SpawnFailed => Ok(ProbeOutcome::SpawnFailed),
    }
}

fn unavailable_diagnostics(
    reason: &str,
    detail: String,
    remediation: String,
    bwrap_path: Option<String>,
    bwrap_version: Option<String>,
    apparmor: Option<bool>,
    seccomp_arch: Option<String>,
) -> SandboxDiagnostics {
    SandboxDiagnostics {
        available: false,
        backend: if bwrap_path.is_some() {
            "bubblewrap".to_string()
        } else {
            "none".to_string()
        },
        reason: reason.to_string(),
        detail,
        remediation,
        bwrap_path,
        bwrap_version,
        userns_available: None,
        apparmor_restricted_userns: apparmor,
        seccomp_arch,
        supported_harnesses: Vec::new(),
    }
}

pub(crate) fn diagnose() -> SandboxDiagnostics {
    let arch = SeccompArch::current();
    let seccomp_arch = arch.as_ref().ok().map(|arch| match arch {
        SeccompArch::Aarch64 => "aarch64".to_string(),
        SeccompArch::X86_64 => "x86_64".to_string(),
    });
    let apparmor = read_apparmor_restriction();
    let Some(bwrap) = resolve_bwrap() else {
        return unavailable_diagnostics(
            "bwrap_missing",
            "bubblewrap (`bwrap`) is not installed or not executable".to_string(),
            "Install the small `bubblewrap` package (for example `sudo apt install bubblewrap`) and re-run `peergent doctor`".to_string(),
            None,
            None,
            apparmor,
            seccomp_arch,
        );
    };
    let bwrap_path = Some(bwrap.to_string_lossy().into_owned());
    let version = bwrap_version(&bwrap);
    if let Err(err) = arch {
        return unavailable_diagnostics(
            "seccomp_arch_unsupported",
            err.to_string(),
            "Use a Linux aarch64 or x86_64 host".to_string(),
            bwrap_path,
            version,
            apparmor,
            seccomp_arch,
        );
    }
    let outcome = match probe_bwrap(&bwrap) {
        Ok(outcome) => outcome,
        Err(err) => {
            return unavailable_diagnostics(
                "probe_failed",
                format!("bubblewrap probe could not run: {}", err.code()),
                "Check local temp directory permissions and re-run `peergent doctor`".to_string(),
                bwrap_path,
                version,
                apparmor,
                seccomp_arch,
            );
        }
    };
    match outcome {
        ProbeOutcome::Passed => SandboxDiagnostics {
            available: true,
            backend: "bubblewrap".to_string(),
            reason: "ok".to_string(),
            detail: "bubblewrap probe passed (user/pid/net/ipc/uts namespaces, minimal mounts, loopback, seccomp)".to_string(),
            remediation: "Ready".to_string(),
            bwrap_path,
            bwrap_version: version,
            userns_available: Some(true),
            apparmor_restricted_userns: apparmor,
            seccomp_arch,
            supported_harnesses: vec!["opencode".to_string()],
        },
        ProbeOutcome::TimedOut => unavailable_diagnostics(
            "probe_timeout",
            "bubblewrap capability probe timed out".to_string(),
            "Check for a stuck security policy or restrictive sandbox and re-run `peergent doctor`".to_string(),
            bwrap_path,
            version,
            apparmor,
            seccomp_arch,
        ),
        ProbeOutcome::SpawnFailed => unavailable_diagnostics(
            "probe_failed",
            "failed to spawn bubblewrap probe".to_string(),
            "Reinstall bubblewrap and re-run `peergent doctor`".to_string(),
            bwrap_path,
            version,
            apparmor,
            seccomp_arch,
        ),
        ProbeOutcome::Failed { stderr } => {
            let permission_denied = stderr.contains("operation not permitted")
                || stderr.contains("permission denied")
                || stderr.contains("uid map")
                || stderr.contains("namespace");
            if apparmor == Some(true) && permission_denied {
                let mut diag = unavailable_diagnostics(
                    "userns_unavailable",
                    "unprivileged user namespaces are restricted (Ubuntu AppArmor userns restriction); bubblewrap cannot create the sandbox".to_string(),
                    "Allow unprivileged user namespaces for bwrap through a distro-supported AppArmor profile (or admin userns policy) for this host; run `peergent doctor` afterward. ACP stays disabled without a working sandbox".to_string(),
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                );
                diag.userns_available = Some(false);
                diag
            } else if stderr.contains("loopback") {
                unavailable_diagnostics(
                    "loopback_unavailable",
                    "bubblewrap could not configure the isolated loopback interface".to_string(),
                    "Check kernel/network-namespace policy; ACP stays disabled until the probe passes".to_string(),
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                )
            } else if stderr.contains("seccomp") || stderr.contains("pr_set_seccomp") {
                unavailable_diagnostics(
                    "seccomp_unavailable",
                    "bubblewrap could not install the seccomp filter".to_string(),
                    "Enable CONFIG_SECCOMP_FILTER in the kernel; ACP stays disabled".to_string(),
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                )
            } else if stderr.contains("unknown option")
                || stderr.contains("unrecognized option")
                || stderr.contains("disable-userns")
                || stderr.contains("assert-userns-disabled")
            {
                unavailable_diagnostics(
                    "bwrap_flags_unsupported",
                    "installed bubblewrap is too old or lacks required security flags".to_string(),
                    "Upgrade bubblewrap (>= 0.8 with --disable-userns/--assert-userns-disabled) and re-run `peergent doctor`".to_string(),
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                )
            } else if stderr.contains("uid map")
                || stderr.contains("new namespace")
                || stderr.contains("namespace")
                || stderr.contains("operation not permitted")
                || stderr.contains("permission denied")
            {
                let detail = if apparmor == Some(true) {
                    "unprivileged user namespaces are restricted (Ubuntu AppArmor userns restriction); bubblewrap cannot create the sandbox".to_string()
                } else {
                    "unprivileged user namespaces are unavailable to bubblewrap".to_string()
                };
                let remediation = if apparmor == Some(true) {
                    "Allow unprivileged user namespaces for bwrap through a distro-supported AppArmor profile (or admin userns policy) for this host; run `peergent doctor` afterward. ACP stays disabled without a working sandbox".to_string()
                } else {
                    "Enable unprivileged user namespaces or install an approved bubblewrap AppArmor profile; ACP stays disabled without a working sandbox".to_string()
                };
                let mut diag = unavailable_diagnostics(
                    "userns_unavailable",
                    detail,
                    remediation,
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                );
                diag.userns_available = Some(false);
                diag
            } else {
                unavailable_diagnostics(
                    "probe_failed",
                    "bubblewrap capability probe failed".to_string(),
                    "Check distro bubblewrap/AppArmor/userns policy and re-run `peergent doctor`".to_string(),
                    bwrap_path,
                    version,
                    apparmor,
                    seccomp_arch,
                )
            }
        }
    }
}

fn write_control_file(path: &Path, content: &str) -> Result<(), SandboxError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|_| {
            SandboxError::Workspace("failed to create sandbox control file".to_string())
        })?;
    file.write_all(content.as_bytes())
        .map_err(|_| SandboxError::Workspace("failed to write sandbox control file".to_string()))?;
    Ok(())
}

fn create_control_etc(control: &Path) -> Result<(), SandboxError> {
    let etc = control.join("etc");
    if !etc.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&etc)
            .map_err(|_| SandboxError::Workspace("failed to create control etc dir".to_string()))?;
    }
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    write_control_file(&etc.join("hosts"), "127.0.0.1 localhost\n::1 localhost\n")?;
    write_control_file(
        &etc.join("resolv.conf"),
        "# no host DNS inside the sandbox\n",
    )?;
    write_control_file(
        &etc.join("passwd"),
        &format!(
            "root:x:0:0:root:/root:/bin/false\npeergent:x:{uid}:{gid}:Peergent sandbox:/workspace/home:/bin/false\n"
        ),
    )?;
    write_control_file(
        &etc.join("group"),
        &format!("root:x:0:\npeergent:x:{gid}:\n"),
    )?;
    write_control_file(
        &etc.join("nsswitch.conf"),
        "passwd: files\ngroup: files\nhosts: files\n",
    )?;
    Ok(())
}

fn fixed_child_env() -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("HOME", WORKSPACE_GUEST.to_string() + "/home"),
        ("TMPDIR", WORKSPACE_GUEST.to_string() + "/tmp"),
        ("TMP", WORKSPACE_GUEST.to_string() + "/tmp"),
        ("TEMP", WORKSPACE_GUEST.to_string() + "/tmp"),
        (
            "XDG_CONFIG_HOME",
            WORKSPACE_GUEST.to_string() + "/home/.config",
        ),
        (
            "XDG_DATA_HOME",
            WORKSPACE_GUEST.to_string() + "/home/.local/share",
        ),
        (
            "XDG_CACHE_HOME",
            WORKSPACE_GUEST.to_string() + "/home/.cache",
        ),
        (
            "XDG_STATE_HOME",
            WORKSPACE_GUEST.to_string() + "/home/.local/state",
        ),
        ("PATH", "/usr/bin:/usr/sbin:/bin:/sbin".to_string()),
        ("LANG", "C.UTF-8".to_string()),
        ("LC_ALL", "C.UTF-8".to_string()),
        ("NO_COLOR", "1".to_string()),
        ("TERM", "dumb".to_string()),
        ("TZ", "UTC".to_string()),
        ("USER", "peergent".to_string()),
        ("LOGNAME", "peergent".to_string()),
    ];
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if Path::new(candidate).exists() {
            env.push(("SSL_CERT_FILE", candidate.to_string()));
            break;
        }
    }
    env
}

pub(crate) fn prepare(config: &SandboxConfig) -> Result<SandboxLaunch, SandboxError> {
    let diag = diagnose();
    if !diag.available {
        return Err(SandboxError::BackendUnavailable(format!(
            "{}: {}",
            diag.reason, diag.detail
        )));
    }
    let bwrap = diag
        .bwrap_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| SandboxError::BackendUnavailable("bubblewrap path missing".to_string()))?;

    let workspace = fs::canonicalize(&config.workspace_host)
        .map_err(|_| SandboxError::Workspace("workspace path is missing".to_string()))?;
    if !workspace.is_dir() {
        return Err(SandboxError::Workspace(
            "workspace must be a directory".to_string(),
        ));
    }
    for sub in ["home", "work", "tmp"] {
        if !workspace.join(sub).is_dir() {
            return Err(SandboxError::Workspace(format!(
                "workspace is missing `{sub}` directory"
            )));
        }
    }
    let control = fs::canonicalize(&config.control_dir_host)
        .map_err(|_| SandboxError::Workspace("control directory is missing".to_string()))?;
    if !control.is_dir() {
        return Err(SandboxError::Workspace(
            "control path must be a directory".to_string(),
        ));
    }
    if control == workspace || control.starts_with(&workspace) || workspace.starts_with(&control) {
        return Err(SandboxError::Workspace(
            "control directory must be outside the writable workspace".to_string(),
        ));
    }
    let socket_path = control.join("proxy.sock");
    let socket_meta = fs::symlink_metadata(&socket_path)
        .map_err(|_| SandboxError::Workspace("proxy socket is missing".to_string()))?;
    if !socket_meta.file_type().is_socket() {
        return Err(SandboxError::Workspace(
            "proxy socket path is not a Unix socket".to_string(),
        ));
    }
    let token_path = control.join("token");
    let token_meta = fs::symlink_metadata(&token_path)
        .map_err(|_| SandboxError::Workspace("proxy token file is missing".to_string()))?;
    if !token_meta.file_type().is_file() || token_meta.permissions().mode() & 0o777 != 0o600 {
        return Err(SandboxError::Workspace(
            "proxy token file must be a 0600 regular file".to_string(),
        ));
    }
    let harness = validate_elf_executable(&config.harness_host)?;
    let relay = validate_elf_executable(&config.relay_host)?;
    for (label, path) in [("harness", &harness), ("relay", &relay)] {
        if path.starts_with(&workspace) || path.starts_with(&control) {
            return Err(SandboxError::InvalidConfig(format!(
                "{label} executable must not live inside the sandbox workspace/control directory"
            )));
        }
    }

    create_control_etc(&control)?;
    let (seccomp_file, seccomp_fd) = prepare_seccomp_fd(&control)?;

    let workspace_str = path_str(&workspace)?;
    let control_str = path_str(&control)?;
    let harness_str = path_str(&harness)?;
    let relay_str = path_str(&relay)?;

    let mut args = bwrap_base_args(Some(seccomp_fd))?;
    args.extend([
        "--dir".to_string(),
        "/workspace".to_string(),
        "--dir".to_string(),
        CONTROL_GUEST.to_string(),
        "--bind".to_string(),
        workspace_str.clone(),
        WORKSPACE_GUEST.to_string(),
        "--ro-bind".to_string(),
        control_str.clone(),
        CONTROL_GUEST.to_string(),
        "--ro-bind".to_string(),
        harness_str.clone(),
        HARNESS_GUEST.to_string(),
        "--ro-bind".to_string(),
        relay_str,
        RELAY_GUEST.to_string(),
    ]);
    for file in ["hosts", "resolv.conf", "passwd", "group", "nsswitch.conf"] {
        let host_file = control.join("etc").join(file);
        args.extend([
            "--ro-bind".to_string(),
            path_str(&host_file)?,
            format!("/etc/{file}"),
        ]);
    }
    args.extend(["--remount-ro".to_string(), "/".to_string()]);
    args.extend(["--chdir".to_string(), format!("{WORKSPACE_GUEST}/work")]);
    for (key, value) in fixed_child_env() {
        args.extend(["--setenv".to_string(), key.to_string(), value]);
    }
    for arg in &config.harness_args {
        if arg.contains('\0') {
            return Err(SandboxError::InvalidConfig(
                "harness argument contains NUL".to_string(),
            ));
        }
    }
    args.extend([
        "--".to_string(),
        RELAY_GUEST.to_string(),
        "sandbox-relay".to_string(),
        "--unix-socket".to_string(),
        format!("{CONTROL_GUEST}/proxy.sock"),
        "--token-file".to_string(),
        format!("{CONTROL_GUEST}/token"),
        "--".to_string(),
        HARNESS_GUEST.to_string(),
    ]);
    args.extend(config.harness_args.iter().cloned());
    Ok(SandboxLaunch {
        program: bwrap,
        args,
        host_cwd: workspace.clone(),
        guest_cwd: PathBuf::from(format!("{WORKSPACE_GUEST}/work")),
        backend: "bubblewrap",
        guards: vec![seccomp_file],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_args_include_required_namespace_and_mount_flags() {
        let args = bwrap_base_args(None).unwrap();
        let joined = args.join(" ");
        for needle in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--disable-userns",
            "--assert-userns-disabled",
            "--die-with-parent",
            "--new-session",
            "--cap-drop ALL",
            "--clearenv",
            "--proc /proc",
            "--dev /dev",
            "--ro-bind /usr/bin /usr/bin",
            "--ro-bind /usr/lib /usr/lib",
            "--ro-bind /usr/share /usr/share",
            "--ro-bind /etc/ssl/certs /etc/ssl/certs",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
        assert!(!joined.contains("--unshare-all"));
    }

    #[test]
    fn mount_list_excludes_private_key_trees_and_usr_local() {
        let args = bwrap_base_args(None).unwrap();
        for pair in args.windows(3) {
            if pair[0] != "--ro-bind" {
                continue;
            }
            let source = pair[1].as_str();
            assert_ne!(source, "/usr", "whole /usr must not be mounted");
            assert_ne!(source, "/etc/ssl", "whole /etc/ssl must not be mounted");
            assert_ne!(source, "/etc/pki", "whole /etc/pki must not be mounted");
            assert!(
                !source.starts_with("/usr/local"),
                "usr-local tree must not be mounted: {source}"
            );
            assert!(
                !source.ends_with("/private"),
                "private key tree must not be mounted: {source}"
            );
        }
        let joined = args.join(" ");
        assert!(joined.contains("/etc/ssl/certs"));
        assert!(joined.contains("/usr/bin"));
    }

    #[test]
    fn relative_path_entries_are_never_used_for_bwrap_resolution() {
        let dir = create_temp_dir("peergent-path-test-").unwrap();
        let fake = dir.path.join("bwrap");
        fs::write(&fake, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let absolute = std::ffi::OsString::from(dir.path.as_os_str());
        assert_eq!(
            resolve_bwrap_from_path(&absolute).as_deref(),
            Some(fs::canonicalize(&fake).unwrap().as_path())
        );
        let relative = format!(".{}", dir.path.display());
        assert!(resolve_bwrap_from_path(std::ffi::OsStr::new(&relative)).is_none());
        assert!(resolve_bwrap_from_path(std::ffi::OsStr::new(".:/nonexistent")).is_none());
    }

    #[test]
    fn elf_validator_rejects_scripts_and_missing_paths() {
        let dir = create_temp_dir("peergent-elf-test-").unwrap();
        let script = dir.path.join("script");
        fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_elf_executable(&script).is_err());
        assert!(validate_elf_executable(&dir.path.join("missing")).is_err());
        assert!(validate_elf_executable(Path::new("/usr/bin/true")).is_ok());
    }

    #[test]
    fn fixed_env_has_no_host_paths_or_proxy_token() {
        let env = fixed_child_env();
        for (key, value) in &env {
            assert!(!key.to_ascii_uppercase().starts_with("PEERGENT"));
            assert!(!value.contains("PROXY"));
            assert!(!value.contains("TOKEN"));
        }
        let keys: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
        for required in [
            "HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
            "PATH",
            "LANG",
            "LC_ALL",
            "NO_COLOR",
            "TERM",
        ] {
            assert!(keys.contains(&required), "missing env {required}");
        }
        let home = env.iter().find(|(k, _)| *k == "HOME").unwrap().1.clone();
        assert_eq!(home, "/workspace/home");
    }

    #[test]
    fn diagnose_reports_consistent_closed_fields() {
        let diag = diagnose();
        assert_eq!(diag.supported_harnesses.is_empty(), !diag.available);
        if diag.available {
            assert_eq!(diag.backend, "bubblewrap");
            assert_eq!(diag.reason, "ok");
            assert_eq!(diag.userns_available, Some(true));
            assert_eq!(diag.supported_harnesses, vec!["opencode"]);
        } else {
            assert!(!diag.remediation.is_empty());
            assert!(!diag.detail.is_empty());
        }
    }
}
