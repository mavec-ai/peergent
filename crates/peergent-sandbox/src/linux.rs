//! Linux bubblewrap backend, probe diagnostics, systemd scope containment,
//! tmpfs workspace seeding, and seccomp filter loading.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use rustix::{
    fs::OFlags as RustixOFlags,
    io::{FdFlags, fcntl_setfd},
    process::{getgid, getuid},
};

use crate::{
    ContainmentDiagnostics, ResourceLimits, SandboxConfig, SandboxDiagnostics, SandboxError,
    SandboxLaunch, ScopeHandle, SeccompArch, seccomp::seccomp_filter_bytes_for,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DIAGNOSTIC_OUTPUT_BYTES: usize = 4096;
const PROBE_RUNTIME_MAX_SECS: u64 = 4;
const PROBE_TMPFS_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SEED_FILES: usize = 8;
const MAX_SEED_FILE_BYTES: u64 = 256 * 1024;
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

fn trusted_bwrap_candidate(candidate: &Path, require_root: bool) -> Option<PathBuf> {
    let meta = fs::metadata(candidate).ok()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    let mode = meta.permissions().mode();
    if mode & 0o6000 != 0 || mode & 0o022 != 0 {
        return None;
    }
    let uid = meta.uid();
    if require_root && uid != 0 {
        return None;
    }
    if !require_root && uid != 0 && uid != getuid().as_raw() {
        return None;
    }
    let canonical = fs::canonicalize(candidate).ok()?;
    let canonical_meta = fs::symlink_metadata(&canonical).ok()?;
    if !canonical_meta.file_type().is_file() {
        return None;
    }
    let canonical_mode = canonical_meta.permissions().mode();
    if canonical_mode & 0o111 == 0 || canonical_mode & 0o6000 != 0 || canonical_mode & 0o022 != 0 {
        return None;
    }
    if require_root && canonical_meta.uid() != 0 {
        return None;
    }
    if !require_root && canonical_meta.uid() != 0 && canonical_meta.uid() != getuid().as_raw() {
        return None;
    }
    let mut file = File::open(&canonical).ok()?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    if &magic != b"\x7fELF" {
        return None;
    }
    Some(canonical)
}

fn resolve_bwrap_from_path(path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if !dir.is_absolute() {
            continue;
        }
        if let Some(canonical) = trusted_bwrap_candidate(&dir.join("bwrap"), false) {
            return Some(canonical);
        }
    }
    None
}

fn resolve_bwrap() -> Option<PathBuf> {
    for fixed in ["/usr/bin/bwrap", "/bin/bwrap"] {
        if let Some(canonical) = trusted_bwrap_candidate(Path::new(fixed), true) {
            return Some(canonical);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    resolve_bwrap_from_path(&path_var)
}

fn resolve_fixed_tool(candidates: &[&str]) -> Option<PathBuf> {
    for fixed in candidates {
        let path = Path::new(fixed);
        if is_executable_file(path)
            && let Ok(canonical) = fs::canonicalize(path)
            && is_executable_file(&canonical)
        {
            return Some(canonical);
        }
    }
    None
}

fn resolve_systemd_run() -> Option<PathBuf> {
    resolve_fixed_tool(&["/usr/bin/systemd-run", "/bin/systemd-run"])
}

fn resolve_systemctl() -> Option<PathBuf> {
    resolve_fixed_tool(&["/usr/bin/systemctl", "/bin/systemctl"])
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

fn detect_apparmor_profile_state_in(etc_dir: &Path, restricted: Option<bool>) -> &'static str {
    if restricted != Some(true) {
        return "not_applicable";
    }
    let disable = etc_dir.join("disable");
    for name in ["bwrap-userns-restrict", "bwrap"] {
        if fs::symlink_metadata(disable.join(name)).is_ok() {
            return "disabled";
        }
    }
    for name in ["bwrap-userns-restrict", "bwrap"] {
        if fs::symlink_metadata(etc_dir.join(name))
            .map(|meta| meta.file_type().is_file())
            .unwrap_or(false)
        {
            return "present";
        }
    }
    "absent"
}

fn detect_apparmor_profile_state(restricted: Option<bool>) -> &'static str {
    detect_apparmor_profile_state_in(Path::new("/etc/apparmor.d"), restricted)
}

fn apparmor_remediation(profile_state: &str, bwrap_path: &str) -> (String, String) {
    let path_note = if bwrap_path != "/usr/bin/bwrap" {
        format!(
            " Note: the shipped profile attaches only to /usr/bin/bwrap (current bwrap: {bwrap_path})."
        )
    } else {
        String::new()
    };
    match profile_state {
        "absent" => (
            "unprivileged user namespaces are restricted by AppArmor (kernel.apparmor_restrict_unprivileged_userns=1); bubblewrap cannot create the sandbox and no bwrap AppArmor profile is installed"
                .to_string(),
            format!(
                "Install the bwrap AppArmor profile shipped with Peergent (contrib/apparmor/bwrap) or run `sudo scripts/install-bwrap-apparmor.sh`, then re-run `peergent doctor`; do not set kernel.apparmor_restrict_unprivileged_userns=0 on shared hosts.{path_note}"
            ),
        ),
        "disabled" => (
            "unprivileged user namespaces are restricted by AppArmor; a bwrap AppArmor profile is disabled under /etc/apparmor.d/disable"
                .to_string(),
            format!(
                "Remove the /etc/apparmor.d/disable entry for the bwrap profile, load it with `sudo apparmor_parser -r /etc/apparmor.d/<profile>`, and re-run `peergent doctor`; do not disable the userns sysctl.{path_note}"
            ),
        ),
        _ => (
            "unprivileged user namespaces are restricted by AppArmor; a bwrap AppArmor profile is installed but is not effective (not loaded, disabled, or not granting userns to /usr/bin/bwrap)"
                .to_string(),
            format!(
                "Load the installed profile with `sudo apparmor_parser -r /etc/apparmor.d/<profile>`, verify /usr/bin/bwrap is the bwrap in use, and re-run `peergent doctor`; do not disable the userns sysctl.{path_note}"
            ),
        ),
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
    envs: &[(&str, &str)],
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
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_child))
        .stderr(Stdio::from(stderr_child));
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = match command.spawn() {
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
    let Ok(BoundedRun::Exited { status, stdout, .. }) =
        run_bounded(bwrap, &args, &[], VERSION_TIMEOUT)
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

fn systemd_scope_args(
    unit: &str,
    limits: &ResourceLimits,
    runtime_max_secs: u64,
    command: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--user".to_string(),
        "--scope".to_string(),
        "--quiet".to_string(),
        "--collect".to_string(),
        format!("--unit={unit}"),
        "-p".to_string(),
        format!("MemoryMax={}", limits.memory_bytes()),
        "-p".to_string(),
        "MemorySwapMax=0".to_string(),
        "-p".to_string(),
        format!("CPUQuota={}%", limits.cpu_percent),
        "-p".to_string(),
        format!("TasksMax={}", limits.tasks_max),
        "-p".to_string(),
        "OOMPolicy=kill".to_string(),
        "-p".to_string(),
        "KillMode=control-group".to_string(),
        "-p".to_string(),
        format!("RuntimeMaxSec={runtime_max_secs}"),
        "-p".to_string(),
        "TimeoutStopSec=1".to_string(),
        "--".to_string(),
    ];
    args.extend(command.iter().cloned());
    args
}

fn bwrap_base_args(
    seccomp_fd: Option<i32>,
    limits: &ResourceLimits,
) -> Result<Vec<String>, SandboxError> {
    let mut args: Vec<String> = [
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
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    args.extend([
        "--size".to_string(),
        limits.tmp_bytes().to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--dir".to_string(),
        "/etc".to_string(),
        "--dir".to_string(),
        "/etc/ssl".to_string(),
        "--dir".to_string(),
        "/etc/pki".to_string(),
        "--dir".to_string(),
        "/etc/pki/tls".to_string(),
        "--dir".to_string(),
        "/usr".to_string(),
        "--dir".to_string(),
        "/run".to_string(),
        "--dir".to_string(),
        "/run/peergent".to_string(),
    ]);

    if !Path::new("/usr").is_dir() {
        return Err(SandboxError::BackendUnavailable(
            "system /usr directory is missing".to_string(),
        ));
    }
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

fn clear_cloexec(file: &File, label: &str) -> Result<i32, SandboxError> {
    fcntl_setfd(file, FdFlags::empty())
        .map_err(|_| SandboxError::Seccomp(format!("failed to clear {label} fd close-on-exec")))?;
    Ok(file.as_raw_fd())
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
    let fd = clear_cloexec(&opened, "seccomp")?;
    Ok((opened, fd))
}

struct ProbeAssets {
    _dir: TempDirGuard,
    _seccomp: File,
    _seed: File,
    bwrap_args: Vec<String>,
}

fn prepare_probe_assets(limits: &ResourceLimits) -> Result<ProbeAssets, SandboxError> {
    let arch = SeccompArch::current()?;
    let _ = seccomp_filter_bytes_for(arch)?;
    let guard = create_temp_dir("peergent-probe-")?;
    let (seccomp_file, seccomp_fd) = prepare_seccomp_fd(&guard.path)?;
    let seed_path = guard.path.join("seed");
    let mut seed_write = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&seed_path)
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe seed".to_string()))?;
    seed_write
        .write_all(b"peergent-probe-seed")
        .map_err(|_| SandboxError::ProbeFailed("failed to prepare probe seed".to_string()))?;
    drop(seed_write);
    let seed_file = File::open(&seed_path)
        .map_err(|_| SandboxError::ProbeFailed("failed to open probe seed".to_string()))?;
    let seed_fd = clear_cloexec(&seed_file, "probe seed")?;

    let mut bwrap_args = bwrap_base_args(Some(seccomp_fd), limits)?;
    bwrap_args.extend([
        "--size".to_string(),
        PROBE_TMPFS_BYTES.to_string(),
        "--tmpfs".to_string(),
        "/probe".to_string(),
        "--perms".to_string(),
        "0700".to_string(),
        "--dir".to_string(),
        "/probe/scratch".to_string(),
        "--perms".to_string(),
        "0600".to_string(),
        "--file".to_string(),
        seed_fd.to_string(),
        "/probe/seed".to_string(),
        "--remount-ro".to_string(),
        "/".to_string(),
        "--".to_string(),
        "/usr/bin/true".to_string(),
    ]);
    Ok(ProbeAssets {
        _dir: guard,
        _seccomp: seccomp_file,
        _seed: seed_file,
        bwrap_args,
    })
}

enum ProbeOutcome {
    Passed,
    Failed { stderr: String },
    TimedOut,
    SpawnFailed,
}

fn probe_bwrap_direct(bwrap: &Path, limits: &ResourceLimits) -> Result<ProbeOutcome, SandboxError> {
    let assets = prepare_probe_assets(limits)?;
    let result = run_bounded(bwrap, &assets.bwrap_args, &[], PROBE_TIMEOUT)?;
    Ok(match result {
        BoundedRun::Exited { status, .. } if status.success() => ProbeOutcome::Passed,
        BoundedRun::Exited { stderr, .. } => ProbeOutcome::Failed {
            stderr: String::from_utf8_lossy(&stderr).to_ascii_lowercase(),
        },
        BoundedRun::TimedOut => ProbeOutcome::TimedOut,
        BoundedRun::SpawnFailed => ProbeOutcome::SpawnFailed,
    })
}

fn cleanup_probe_scope(systemctl: &Path, unit: &str, runtime_dir: &str) {
    let handle = ScopeHandle::new(
        systemctl.to_path_buf(),
        unit.to_string(),
        runtime_dir.to_string(),
    );
    let _ = handle.kill();
}

fn probe_containment(
    limits: &ResourceLimits,
    systemd_run: Option<PathBuf>,
    systemctl: Option<PathBuf>,
    runtime_dir: String,
) -> (ContainmentDiagnostics, Option<PathBuf>, Option<PathBuf>) {
    let fail = |reason: &str,
                detail: &str,
                remediation: &str,
                systemd_run_path: Option<PathBuf>,
                systemctl_path: Option<PathBuf>| {
        (
            ContainmentDiagnostics {
                backend: "none".to_string(),
                enforced: false,
                reason: reason.to_string(),
                detail: detail.to_string(),
                remediation: remediation.to_string(),
                systemd_run_path: systemd_run_path
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                systemctl_path: systemctl_path
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                limits: *limits,
            },
            systemd_run_path,
            systemctl_path,
        )
    };
    if limits.validate().is_err() {
        return fail(
            "invalid_limits",
            "resource limits configuration is invalid",
            "Fix the ACP resource limit settings and re-run `peergent doctor`; ACP stays disabled until limits are valid",
            systemd_run,
            systemctl,
        );
    }
    let Some(systemd_run_path) = systemd_run.clone() else {
        return fail(
            "systemd_run_missing",
            "systemd-run is not installed at /usr/bin/systemd-run",
            "Install systemd (user manager with cgroup v2 delegation) and re-run `peergent doctor`; ACP stays disabled without enforced CPU/memory/PID limits",
            None,
            systemctl,
        );
    };
    let Some(systemctl_path) = systemctl.clone() else {
        return fail(
            "systemctl_missing",
            "systemctl is not installed at /usr/bin/systemctl",
            "Install systemd and re-run `peergent doctor`; ACP stays disabled without enforced CPU/memory/PID limits",
            Some(systemd_run_path),
            None,
        );
    };
    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
    let has_controllers = ["memory", "cpu", "pids"]
        .iter()
        .all(|needed| controllers.split_whitespace().any(|item| item == *needed));
    if !has_controllers {
        return fail(
            "cgroup_v2_unavailable",
            "cgroup v2 with memory, cpu, and pids controllers is required for resource containment",
            "Run on a cgroup v2 systemd host with delegated user controllers; ACP stays disabled without enforced limits",
            Some(systemd_run_path),
            Some(systemctl_path),
        );
    }
    if !Path::new(&runtime_dir).is_dir() {
        return fail(
            "systemd_user_unavailable",
            "systemd user runtime directory /run/user/<uid> is unavailable",
            "Log in as the user or enable linger (`loginctl enable-linger <user>`) so a systemd user manager is running, then re-run `peergent doctor`; ACP stays disabled without enforced limits",
            Some(systemd_run_path),
            Some(systemctl_path),
        );
    }
    let unit = format!("peergent-probe-{}.scope", uuid::Uuid::new_v4().simple());
    let args = systemd_scope_args(
        &unit,
        limits,
        PROBE_RUNTIME_MAX_SECS,
        &["/usr/bin/true".to_string()],
    );
    let outcome = run_bounded(
        &systemd_run_path,
        &args,
        &[("XDG_RUNTIME_DIR", runtime_dir.as_str())],
        PROBE_TIMEOUT,
    );
    let reason = match outcome {
        Ok(BoundedRun::Exited { status, .. }) if status.success() => {
            return (
                ContainmentDiagnostics {
                    backend: "systemd_user_scope".to_string(),
                    enforced: true,
                    reason: "ok".to_string(),
                    detail: "systemd user scope containment probe passed (CPUQuota, MemoryMax, MemorySwapMax=0, TasksMax, OOM kill, RuntimeMaxSec)".to_string(),
                    remediation: "Ready".to_string(),
                    systemd_run_path: Some(systemd_run_path.to_string_lossy().into_owned()),
                    systemctl_path: Some(systemctl_path.to_string_lossy().into_owned()),
                    limits: *limits,
                },
                Some(systemd_run_path),
                Some(systemctl_path),
            );
        }
        Ok(BoundedRun::Exited { stderr, .. }) => {
            cleanup_probe_scope(&systemctl_path, &unit, &runtime_dir);
            let lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
            if lower.contains("failed to connect")
                || lower.contains("runtime directory")
                || lower.contains("xdg_runtime_dir")
                || lower.contains("dbus")
            {
                "systemd_user_unavailable"
            } else {
                "containment_probe_failed"
            }
        }
        Ok(BoundedRun::TimedOut) => {
            cleanup_probe_scope(&systemctl_path, &unit, &runtime_dir);
            "containment_probe_failed"
        }
        Ok(BoundedRun::SpawnFailed) | Err(_) => "containment_probe_failed",
    };
    let (detail, remediation) = match reason {
        "systemd_user_unavailable" => (
            "cannot connect to the systemd user manager; a live user manager/socket is required for resource containment",
            "Run inside a systemd user session (normal desktop login; for headless use `loginctl enable-linger <user>` and start a user manager), then re-run `peergent doctor`; ACP stays disabled without enforced limits",
        ),
        _ => (
            "systemd user scope containment probe failed (properties rejected, cgroup controllers unavailable, or user manager error)",
            "Check that the systemd user manager accepts MemoryMax, MemorySwapMax, CPUQuota, TasksMax, OOMPolicy, KillMode, RuntimeMaxSec, and TimeoutStopSec with cgroup v2 memory/cpu/pids delegation, then re-run `peergent doctor`; ACP stays disabled without enforced limits",
        ),
    };
    fail(
        reason,
        detail,
        remediation,
        Some(systemd_run_path),
        Some(systemctl_path),
    )
}

fn probe_bwrap_under_scope(
    bwrap: &Path,
    limits: &ResourceLimits,
    systemd_run: &Path,
    systemctl: &Path,
    runtime_dir: &str,
) -> Result<ProbeOutcome, SandboxError> {
    let assets = prepare_probe_assets(limits)?;
    let unit = format!("peergent-probe-{}.scope", uuid::Uuid::new_v4().simple());
    let mut command = vec![path_str(bwrap)?];
    command.extend(assets.bwrap_args.iter().cloned());
    let args = systemd_scope_args(&unit, limits, PROBE_RUNTIME_MAX_SECS, &command);
    let result = run_bounded(
        systemd_run,
        &args,
        &[("XDG_RUNTIME_DIR", runtime_dir)],
        PROBE_TIMEOUT,
    )?;
    let outcome = match result {
        BoundedRun::Exited { status, .. } if status.success() => ProbeOutcome::Passed,
        BoundedRun::Exited { stderr, .. } => ProbeOutcome::Failed {
            stderr: String::from_utf8_lossy(&stderr).to_ascii_lowercase(),
        },
        BoundedRun::TimedOut => ProbeOutcome::TimedOut,
        BoundedRun::SpawnFailed => ProbeOutcome::SpawnFailed,
    };
    if !matches!(outcome, ProbeOutcome::Passed) {
        cleanup_probe_scope(systemctl, &unit, runtime_dir);
    }
    Ok(outcome)
}

fn base_diagnostics(
    bwrap_path: Option<String>,
    bwrap_version: Option<String>,
    apparmor: Option<bool>,
    profile_state: Option<String>,
    seccomp_arch: Option<String>,
    containment: Option<ContainmentDiagnostics>,
) -> SandboxDiagnostics {
    SandboxDiagnostics {
        available: false,
        backend: if bwrap_path.is_some() {
            "bubblewrap".to_string()
        } else {
            "none".to_string()
        },
        reason: String::new(),
        detail: String::new(),
        remediation: String::new(),
        bwrap_path,
        bwrap_version,
        userns_available: None,
        apparmor_restricted_userns: apparmor,
        apparmor_bwrap_profile: profile_state,
        seccomp_arch,
        containment,
        supported_harnesses: Vec::new(),
    }
}

fn unavailable(
    mut diag: SandboxDiagnostics,
    reason: &str,
    detail: String,
    remediation: String,
    userns_available: Option<bool>,
) -> SandboxDiagnostics {
    diag.available = false;
    diag.reason = reason.to_string();
    diag.detail = detail;
    diag.remediation = remediation;
    diag.userns_available = userns_available;
    diag.supported_harnesses = Vec::new();
    diag
}

fn classify_bwrap_failure(
    stderr: &str,
    apparmor: Option<bool>,
    profile_state: &str,
    bwrap_path: &str,
) -> (String, String, String, Option<bool>) {
    let permission_denied = stderr.contains("operation not permitted")
        || stderr.contains("permission denied")
        || stderr.contains("uid map")
        || stderr.contains("namespace");
    if apparmor == Some(true) && permission_denied {
        let (detail, remediation) = apparmor_remediation(profile_state, bwrap_path);
        return (
            "userns_unavailable".to_string(),
            format!(
                "unprivileged user namespaces are restricted by AppArmor (kernel.apparmor_restrict_unprivileged_userns=1); bubblewrap cannot create the sandbox. {detail}"
            ),
            remediation,
            Some(false),
        );
    }
    if stderr.contains("loopback") {
        return (
            "loopback_unavailable".to_string(),
            "bubblewrap could not configure the isolated loopback interface".to_string(),
            "Check kernel/network-namespace policy; ACP stays disabled until the probe passes"
                .to_string(),
            None,
        );
    }
    if stderr.contains("seccomp") || stderr.contains("pr_set_seccomp") {
        return (
            "seccomp_unavailable".to_string(),
            "bubblewrap could not install the seccomp filter".to_string(),
            "Enable CONFIG_SECCOMP_FILTER in the kernel; ACP stays disabled".to_string(),
            None,
        );
    }
    if stderr.contains("unknown option")
        || stderr.contains("unrecognized option")
        || stderr.contains("disable-userns")
        || stderr.contains("assert-userns-disabled")
    {
        return (
            "bwrap_flags_unsupported".to_string(),
            "installed bubblewrap is too old or lacks required security options (--disable-userns, --assert-userns-disabled, --size)".to_string(),
            "Upgrade bubblewrap to >= 0.9.0 (for --disable-userns/--assert-userns-disabled/--size) and re-run `peergent doctor`".to_string(),
            None,
        );
    }
    if stderr.contains("uid map")
        || stderr.contains("new namespace")
        || stderr.contains("namespace")
        || stderr.contains("operation not permitted")
        || stderr.contains("permission denied")
    {
        let detail = if apparmor == Some(true) {
            let (detail, _) = apparmor_remediation(profile_state, bwrap_path);
            format!("bubblewrap cannot create the sandbox. {detail}")
        } else {
            "unprivileged user namespaces are unavailable to bubblewrap".to_string()
        };
        let remediation = if apparmor == Some(true) {
            let (_, remediation) = apparmor_remediation(profile_state, bwrap_path);
            remediation
        } else {
            "Enable unprivileged user namespaces or install an approved bubblewrap AppArmor profile; ACP stays disabled without a working sandbox".to_string()
        };
        return (
            "userns_unavailable".to_string(),
            detail,
            remediation,
            Some(false),
        );
    }
    (
        "probe_failed".to_string(),
        "bubblewrap capability probe failed".to_string(),
        "Check distro bubblewrap/AppArmor/userns policy and re-run `peergent doctor`".to_string(),
        None,
    )
}

pub(crate) fn diagnose(limits: &ResourceLimits) -> SandboxDiagnostics {
    let arch = SeccompArch::current();
    let seccomp_arch = arch.as_ref().ok().map(|arch| match arch {
        SeccompArch::Aarch64 => "aarch64".to_string(),
        SeccompArch::X86_64 => "x86_64".to_string(),
    });
    let apparmor = read_apparmor_restriction();
    let profile_state = detect_apparmor_profile_state(apparmor).to_string();
    let runtime_dir = format!("/run/user/{}", getuid().as_raw());
    let (containment, systemd_run, systemctl) = probe_containment(
        limits,
        resolve_systemd_run(),
        resolve_systemctl(),
        runtime_dir.clone(),
    );
    if containment.reason == "invalid_limits" {
        let base = base_diagnostics(
            None,
            None,
            apparmor,
            Some(profile_state),
            seccomp_arch,
            Some(containment.clone()),
        );
        return unavailable(
            base,
            "invalid_limits",
            containment.detail.clone(),
            containment.remediation.clone(),
            None,
        );
    }
    let append_containment = |mut detail: String, mut remediation: String| {
        if !containment.enforced {
            detail = format!(
                "{detail} Containment also unavailable ({}): {}",
                containment.reason, containment.detail
            );
            remediation = format!(
                "{remediation} Also fix containment: {}",
                containment.remediation
            );
        }
        (detail, remediation)
    };

    let Some(bwrap) = resolve_bwrap() else {
        let base = base_diagnostics(
            None,
            None,
            apparmor,
            Some(profile_state),
            seccomp_arch,
            Some(containment.clone()),
        );
        let (detail, remediation) = append_containment(
            "bubblewrap (`bwrap`) is not installed, not executable, or untrusted (must be a native ELF without setuid/setgid and not group/world-writable; /usr/bin/bwrap must be root-owned)".to_string(),
            "Install the small trusted `bubblewrap` package (>= 0.9.0, root-owned, for example `sudo apt install bubblewrap`) and re-run `peergent doctor`".to_string(),
        );
        return unavailable(base, "bwrap_missing", detail, remediation, None);
    };
    let bwrap_path_text = bwrap.to_string_lossy().into_owned();
    let bwrap_path = Some(bwrap_path_text.clone());
    let version = bwrap_version(&bwrap);
    if let Err(err) = arch {
        let base = base_diagnostics(
            bwrap_path,
            version,
            apparmor,
            Some(profile_state),
            seccomp_arch,
            Some(containment.clone()),
        );
        let (detail, remediation) = append_containment(
            err.to_string(),
            "Use a Linux aarch64 or x86_64 host".to_string(),
        );
        return unavailable(base, "seccomp_arch_unsupported", detail, remediation, None);
    }

    let base = base_diagnostics(
        bwrap_path.clone(),
        version.clone(),
        apparmor,
        Some(profile_state.clone()),
        seccomp_arch.clone(),
        Some(containment.clone()),
    );
    // Layer 1: direct bwrap probe preserves userns/AppArmor/seccomp attribution.
    let direct = match probe_bwrap_direct(&bwrap, limits) {
        Ok(outcome) => outcome,
        Err(err) => {
            return unavailable(
                base,
                "probe_failed",
                format!("bubblewrap probe could not run: {}", err.code()),
                "Check local temp directory permissions and re-run `peergent doctor`".to_string(),
                None,
            );
        }
    };
    let direct_failure = match direct {
        ProbeOutcome::Passed => None,
        ProbeOutcome::TimedOut => Some((
            "probe_timeout".to_string(),
            "bubblewrap capability probe timed out".to_string(),
            "Check for a stuck security policy or restrictive sandbox and re-run `peergent doctor`"
                .to_string(),
            None,
        )),
        ProbeOutcome::SpawnFailed => Some((
            "probe_failed".to_string(),
            "failed to spawn bubblewrap probe".to_string(),
            "Reinstall bubblewrap and re-run `peergent doctor`".to_string(),
            None,
        )),
        ProbeOutcome::Failed { stderr } => Some(classify_bwrap_failure(
            &stderr,
            apparmor,
            &profile_state,
            &bwrap_path_text,
        )),
    };
    if let Some((reason, mut detail, mut remediation, userns_available)) = direct_failure {
        if !containment.enforced {
            detail = format!(
                "{detail} Containment also unavailable ({}): {}",
                containment.reason, containment.detail
            );
            remediation = format!(
                "{remediation} Also fix containment: {}",
                containment.remediation
            );
        }
        return unavailable(base, &reason, detail, remediation, userns_available);
    }

    // Layer 2: scope probe with a benign binary (containment-only).
    if !containment.enforced {
        return unavailable(
            base,
            "containment_unavailable",
            containment.detail.clone(),
            containment.remediation.clone(),
            Some(true),
        );
    }
    let (Some(systemd_run), Some(systemctl)) = (systemd_run, systemctl) else {
        return unavailable(
            base,
            "containment_unavailable",
            "systemd containment tools are unavailable".to_string(),
            "Install systemd (user manager with cgroup v2 delegation) and re-run `peergent doctor`"
                .to_string(),
            Some(true),
        );
    };

    // Layer 3: combined bwrap-under-scope probe.
    match probe_bwrap_under_scope(&bwrap, limits, &systemd_run, &systemctl, &runtime_dir) {
        Ok(ProbeOutcome::Passed) => SandboxDiagnostics {
            available: true,
            backend: "bubblewrap".to_string(),
            reason: "ok".to_string(),
            detail: "bubblewrap probe passed (user/pid/net/ipc/uts namespaces, narrow mounts, sized tmpfs seed, loopback, seccomp) under systemd user-scope containment".to_string(),
            remediation: "Ready".to_string(),
            bwrap_path,
            bwrap_version: version,
            userns_available: Some(true),
            apparmor_restricted_userns: apparmor,
            apparmor_bwrap_profile: Some(profile_state),
            seccomp_arch,
            containment: Some(containment),
            supported_harnesses: vec!["opencode".to_string()],
        },
        Ok(ProbeOutcome::Failed { stderr }) => {
            let _ = stderr;
            let mut failed_containment = containment;
            failed_containment.enforced = false;
            failed_containment.backend = "none".to_string();
            failed_containment.reason = "containment_probe_failed".to_string();
            failed_containment.detail = "systemd user scope probe passed but the combined bubblewrap-under-scope probe failed".to_string();
            failed_containment.remediation = "Check the systemd user manager/cgroup v2 scope and bubblewrap compatibility, then re-run `peergent doctor`; ACP stays disabled".to_string();
            let mut base = base;
            base.containment = Some(failed_containment);
            unavailable(
                base,
                "probe_failed",
                "bubblewrap capability probe failed under systemd user scope containment".to_string(),
                "Check systemd user manager/cgroup v2 scope and bubblewrap compatibility (including --size/--file support), then re-run `peergent doctor`; ACP stays disabled".to_string(),
                Some(true),
            )
        }
        Ok(ProbeOutcome::TimedOut) | Ok(ProbeOutcome::SpawnFailed) | Err(_) => {
            let mut failed_containment = containment;
            failed_containment.enforced = false;
            failed_containment.backend = "none".to_string();
            failed_containment.reason = "containment_probe_failed".to_string();
            failed_containment.detail = "systemd user scope probe passed but the combined bubblewrap-under-scope probe did not complete".to_string();
            failed_containment.remediation = "Check the systemd user manager/cgroup v2 scope and bubblewrap compatibility, then re-run `peergent doctor`; ACP stays disabled".to_string();
            let mut base = base;
            base.containment = Some(failed_containment);
            unavailable(
                base,
                "probe_failed",
                "bubblewrap capability probe did not complete under systemd user scope containment".to_string(),
                "Check systemd user manager/cgroup v2 scope and retry `peergent doctor`; ACP stays disabled".to_string(),
                Some(true),
            )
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

fn validate_seed_guest_path(path: &Path) -> Result<String, SandboxError> {
    let text = path_str(path)?;
    let Some(rest) = text.strip_prefix("/workspace/home/") else {
        return Err(SandboxError::InvalidConfig(
            "seed guest path must be under /workspace/home/".to_string(),
        ));
    };
    if rest.is_empty() || rest.ends_with('/') || rest.contains('\\') {
        return Err(SandboxError::InvalidConfig(
            "seed guest path is invalid".to_string(),
        ));
    }
    for part in rest.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
            return Err(SandboxError::InvalidConfig(
                "seed guest path contains an invalid component".to_string(),
            ));
        }
    }
    Ok(text)
}

fn seed_parent_dirs(guest_path: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut current = String::new();
    let parts: Vec<&str> = guest_path.trim_start_matches('/').split('/').collect();
    if parts.len() <= 1 {
        return dirs;
    }
    for part in &parts[..parts.len() - 1] {
        current.push('/');
        current.push_str(part);
        if current != "/workspace" && current != "/workspace/home" {
            dirs.push(current.clone());
        }
    }
    dirs
}

fn open_seed_file(path: &Path) -> Result<(File, i32), SandboxError> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        SandboxError::InvalidConfig("staged seed file is missing or unreadable".to_string())
    })?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::InvalidConfig(
            "staged seed file must be a regular file (symlinks are rejected)".to_string(),
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        return Err(SandboxError::InvalidConfig(
            "staged seed file must have mode 0600".to_string(),
        ));
    }
    if meta.uid() != getuid().as_raw() {
        return Err(SandboxError::InvalidConfig(
            "staged seed file must be owned by the current user".to_string(),
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_SEED_FILE_BYTES {
        return Err(SandboxError::InvalidConfig(
            "staged seed file has an invalid size".to_string(),
        ));
    }
    let nofollow = i32::try_from(RustixOFlags::NOFOLLOW.bits()).map_err(|_| {
        SandboxError::InvalidConfig("failed to prepare seed no-follow flag".to_string())
    })?;
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(nofollow);
    let file = options
        .open(path)
        .map_err(|_| SandboxError::InvalidConfig("staged seed file is unreadable".to_string()))?;
    let opened = file
        .metadata()
        .map_err(|_| SandboxError::InvalidConfig("staged seed file is unreadable".to_string()))?;
    if !opened.file_type().is_file()
        || opened.permissions().mode() & 0o777 != 0o600
        || opened.uid() != getuid().as_raw()
        || opened.len() == 0
        || opened.len() > MAX_SEED_FILE_BYTES
    {
        return Err(SandboxError::InvalidConfig(
            "staged seed file failed validation".to_string(),
        ));
    }
    let fd = clear_cloexec(&file, "seed").map_err(|_| {
        SandboxError::InvalidConfig("failed to clear seed fd close-on-exec".to_string())
    })?;
    Ok((file, fd))
}

pub(crate) fn prepare(config: &SandboxConfig) -> Result<SandboxLaunch, SandboxError> {
    config.resource_limits.validate()?;
    let runtime_max_secs = config.resource_limits.runtime_max_secs(config.timeout)?;
    let diag = diagnose(&config.resource_limits);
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
    let containment = diag.containment.as_ref().ok_or_else(|| {
        SandboxError::BackendUnavailable("containment diagnostics missing".to_string())
    })?;
    let systemd_run = containment
        .systemd_run_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| SandboxError::BackendUnavailable("systemd-run path missing".to_string()))?;
    let systemctl = containment
        .systemctl_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| SandboxError::BackendUnavailable("systemctl path missing".to_string()))?;
    let runtime_dir = format!("/run/user/{}", getuid().as_raw());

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

    if config.seed_files.len() > MAX_SEED_FILES {
        return Err(SandboxError::InvalidConfig(
            "too many staged seed files".to_string(),
        ));
    }
    let mut seed_entries: Vec<(File, i32, String)> = Vec::new();
    for seed in &config.seed_files {
        let guest = validate_seed_guest_path(&seed.guest_path)?;
        let (file, fd) = open_seed_file(&seed.host_path)?;
        seed_entries.push((file, fd, guest));
    }

    create_control_etc(&control)?;
    let (seccomp_file, seccomp_fd) = prepare_seccomp_fd(&control)?;
    let mut guards = vec![seccomp_file];

    let control_str = path_str(&control)?;
    let harness_str = path_str(&harness)?;
    let relay_str = path_str(&relay)?;

    let mut bwrap_args = bwrap_base_args(Some(seccomp_fd), &config.resource_limits)?;
    let workspace_size = config.resource_limits.workspace_bytes().to_string();
    bwrap_args.extend(
        [
            "--size",
            workspace_size.as_str(),
            "--tmpfs",
            WORKSPACE_GUEST,
        ]
        .map(str::to_string),
    );
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for dir in [
        "/workspace/home",
        "/workspace/work",
        "/workspace/tmp",
        "/workspace/home/.local",
        "/workspace/home/.local/share",
        "/workspace/home/.local/state",
        "/workspace/home/.config",
        "/workspace/home/.cache",
    ] {
        dirs.insert(dir.to_string());
    }
    for (_, _, guest) in &seed_entries {
        dirs.extend(seed_parent_dirs(guest));
    }
    for dir in dirs {
        bwrap_args.extend([
            "--perms".to_string(),
            "0700".to_string(),
            "--dir".to_string(),
            dir,
        ]);
    }
    for (_, fd, guest) in &seed_entries {
        bwrap_args.extend([
            "--perms".to_string(),
            "0600".to_string(),
            "--file".to_string(),
            fd.to_string(),
            guest.clone(),
        ]);
    }
    bwrap_args.extend([
        "--dir".to_string(),
        CONTROL_GUEST.to_string(),
        "--ro-bind".to_string(),
        control_str,
        CONTROL_GUEST.to_string(),
        "--ro-bind".to_string(),
        harness_str,
        HARNESS_GUEST.to_string(),
        "--ro-bind".to_string(),
        relay_str,
        RELAY_GUEST.to_string(),
    ]);
    for file in ["hosts", "resolv.conf", "passwd", "group", "nsswitch.conf"] {
        let host_file = control.join("etc").join(file);
        bwrap_args.extend([
            "--ro-bind".to_string(),
            path_str(&host_file)?,
            format!("/etc/{file}"),
        ]);
    }
    bwrap_args.extend(["--remount-ro".to_string(), "/".to_string()]);
    bwrap_args.extend(["--chdir".to_string(), format!("{WORKSPACE_GUEST}/work")]);
    for (key, value) in fixed_child_env() {
        bwrap_args.extend(["--setenv".to_string(), key.to_string(), value]);
    }
    for arg in &config.harness_args {
        if arg.contains('\0') {
            return Err(SandboxError::InvalidConfig(
                "harness argument contains NUL".to_string(),
            ));
        }
    }
    let mut relay_command = vec![
        RELAY_GUEST.to_string(),
        "sandbox-relay".to_string(),
        "--unix-socket".to_string(),
        format!("{CONTROL_GUEST}/proxy.sock"),
        "--token-file".to_string(),
        format!("{CONTROL_GUEST}/token"),
        "--file-limit-bytes".to_string(),
        config.resource_limits.file_bytes().to_string(),
        "--".to_string(),
        HARNESS_GUEST.to_string(),
    ];
    relay_command.extend(config.harness_args.iter().cloned());
    bwrap_args.extend(["--".to_string()].into_iter().chain(relay_command));

    let mut command = vec![path_str(&bwrap)?];
    command.extend(bwrap_args);
    let unit = format!("peergent-acp-{}.scope", uuid::Uuid::new_v4().simple());
    let args = systemd_scope_args(&unit, &config.resource_limits, runtime_max_secs, &command);
    let scope = Some(ScopeHandle::new(systemctl, unit, runtime_dir.clone()));
    for (file, _, _) in seed_entries {
        guards.push(file);
    }
    Ok(SandboxLaunch {
        program: systemd_run,
        args,
        host_cwd: workspace,
        guest_cwd: PathBuf::from(format!("{WORKSPACE_GUEST}/work")),
        backend: "bubblewrap",
        env: vec![("XDG_RUNTIME_DIR".to_string(), runtime_dir)],
        scope,
        guards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_args_include_required_namespace_and_mount_flags() {
        let args = bwrap_base_args(None, &ResourceLimits::default()).unwrap();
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
            "--size 67108864 --tmpfs /tmp",
            "--ro-bind /usr/bin /usr/bin",
            "--ro-bind /usr/lib /usr/lib",
            "--ro-bind /usr/share /usr/share",
            "--ro-bind /etc/ssl/certs /etc/ssl/certs",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
        assert!(!joined.contains("--unshare-all"));
        assert_eq!(
            args.iter().filter(|arg| *arg == "/tmp").count(),
            1,
            "exactly one /tmp tmpfs expected: {joined}"
        );
        assert!(
            joined.contains("--size 67108864 --tmpfs /tmp"),
            "tmpfs /tmp must be sized"
        );
    }

    #[test]
    fn mount_list_excludes_private_key_trees_and_usr_local() {
        let args = bwrap_base_args(None, &ResourceLimits::default()).unwrap();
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
        fs::copy("/usr/bin/true", &fake).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let absolute = std::ffi::OsString::from(dir.path.as_os_str());
        assert_eq!(
            resolve_bwrap_from_path(&absolute).as_deref(),
            Some(fs::canonicalize(&fake).unwrap().as_path())
        );
        let relative = format!(".{}", dir.path.display());
        assert!(resolve_bwrap_from_path(std::ffi::OsStr::new(&relative)).is_none());
        assert!(resolve_bwrap_from_path(std::ffi::OsStr::new(".:/nonexistent")).is_none());
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(resolve_bwrap_from_path(&absolute).is_none());
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(resolve_bwrap_from_path(&absolute).is_none());
    }

    #[test]
    fn diagnose_invalid_limits_returns_top_level_invalid_limits() {
        let invalid = ResourceLimits {
            memory_mib: 1,
            ..ResourceLimits::default()
        };
        let diag = diagnose(&invalid);
        assert_eq!(diag.reason, "invalid_limits");
        assert!(!diag.available);
        assert_eq!(
            diag.containment.as_ref().map(|c| c.reason.as_str()),
            Some("invalid_limits")
        );
    }

    #[test]
    fn fixed_tool_resolution_uses_only_explicit_paths() {
        assert!(resolve_fixed_tool(&["/definitely/missing"]).is_none());
        let resolved = resolve_fixed_tool(&["/usr/bin/true", "/bin/true"]);
        assert!(resolved.is_some());
    }

    #[test]
    fn apparmor_profile_state_detection_handles_temp_root_states() {
        let dir = create_temp_dir("peergent-aa-state-").unwrap();
        let etc = dir.path.join("etc");
        fs::create_dir_all(&etc).unwrap();
        assert_eq!(
            detect_apparmor_profile_state_in(&etc, None),
            "not_applicable"
        );
        assert_eq!(
            detect_apparmor_profile_state_in(&etc, Some(false)),
            "not_applicable"
        );
        assert_eq!(detect_apparmor_profile_state_in(&etc, Some(true)), "absent");
        fs::write(etc.join("bwrap"), "profile bwrap /usr/bin/bwrap {}\n").unwrap();
        assert_eq!(
            detect_apparmor_profile_state_in(&etc, Some(true)),
            "present"
        );
        let disable = etc.join("disable");
        fs::create_dir_all(&disable).unwrap();
        fs::write(disable.join("bwrap"), "").unwrap();
        assert_eq!(
            detect_apparmor_profile_state_in(&etc, Some(true)),
            "disabled"
        );
        fs::remove_file(disable.join("bwrap")).unwrap();
        fs::write(etc.join("bwrap-userns-restrict"), "profile\n").unwrap();
        assert_eq!(
            detect_apparmor_profile_state_in(&etc, Some(true)),
            "present"
        );
    }

    #[test]
    fn apparmor_remediation_never_suggests_sysctl_zero_and_notes_path() {
        for state in ["absent", "disabled", "present"] {
            let (detail, remediation) = apparmor_remediation(state, "/usr/local/bin/bwrap");
            assert!(!detail.is_empty() && !remediation.is_empty());
            assert!(
                !remediation.contains("sysctl -w"),
                "must not suggest changing sysctl"
            );
            assert!(
                remediation.contains("do not set") || remediation.contains("do not disable"),
                "remediation must explicitly warn against weakening sysctl: {remediation}"
            );
            assert!(remediation.contains("install-bwrap-apparmor.sh") || state != "absent");
            assert!(remediation.contains("/usr/bin/bwrap"));
        }
        let (_, absent) = apparmor_remediation("absent", "/usr/bin/bwrap");
        assert!(absent.contains("contrib/apparmor/bwrap"));
        assert!(absent.contains("install-bwrap-apparmor.sh"));
    }

    #[test]
    fn systemd_scope_args_include_required_properties_and_backstop() {
        let limits = ResourceLimits::default();
        let args = systemd_scope_args(
            "peergent-acp-test.scope",
            &limits,
            125,
            &["/usr/bin/bwrap".to_string(), "--foo".to_string()],
        );
        let joined = args.join(" ");
        for needle in [
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--unit=peergent-acp-test.scope",
            "-p MemoryMax=1073741824",
            "-p MemorySwapMax=0",
            "-p CPUQuota=100%",
            "-p TasksMax=128",
            "-p OOMPolicy=kill",
            "-p KillMode=control-group",
            "-p RuntimeMaxSec=125",
            "-p TimeoutStopSec=1",
            "-- /usr/bin/bwrap --foo",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
    }

    #[test]
    fn seed_guest_paths_are_strict_and_parent_dirs_are_ordered() {
        for bad in [
            "/etc/passwd",
            "/workspace/home/",
            "/workspace/home/../etc",
            "/workspace/home/.local//x",
            "/workspace/home//x",
        ] {
            assert!(
                validate_seed_guest_path(Path::new(bad)).is_err(),
                "{bad} must be rejected"
            );
        }
        let good = "/workspace/home/.local/share/opencode/auth.json";
        assert_eq!(validate_seed_guest_path(Path::new(good)).unwrap(), good);
        assert_eq!(
            seed_parent_dirs(good),
            vec![
                "/workspace/home/.local",
                "/workspace/home/.local/share",
                "/workspace/home/.local/share/opencode"
            ]
        );
    }

    #[test]
    fn seed_file_validation_rejects_wrong_mode_symlink_missing_and_oversize() {
        let dir = create_temp_dir("peergent-seed-test-").unwrap();
        let good = dir.path.join("good");
        fs::write(&good, b"{}").unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
        let (_, fd) = open_seed_file(&good).unwrap();
        assert!(fd >= 0);
        let wrong = dir.path.join("wrong");
        fs::write(&wrong, b"{}").unwrap();
        fs::set_permissions(&wrong, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_seed_file(&wrong).is_err());
        let link = dir.path.join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(open_seed_file(&link).is_err());
        assert!(open_seed_file(&dir.path.join("missing")).is_err());
        let big = dir.path.join("big");
        fs::write(&big, vec![b'a'; (MAX_SEED_FILE_BYTES + 1) as usize]).unwrap();
        fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open_seed_file(&big).is_err());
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
        let diag = diagnose(&ResourceLimits::default());
        assert_eq!(diag.supported_harnesses.is_empty(), !diag.available);
        assert!(diag.apparmor_bwrap_profile.is_some());
        assert!(diag.containment.is_some());
        if diag.available {
            assert_eq!(diag.backend, "bubblewrap");
            assert_eq!(diag.reason, "ok");
            assert_eq!(diag.userns_available, Some(true));
            assert_eq!(diag.supported_harnesses, vec!["opencode"]);
            let containment = diag.containment.unwrap();
            assert!(containment.enforced);
            assert_eq!(containment.reason, "ok");
            assert_eq!(containment.backend, "systemd_user_scope");
        } else {
            assert!(!diag.remediation.is_empty());
            assert!(!diag.detail.is_empty());
        }
    }

    fn proc_cmdline_contains(marker: &str) -> bool {
        let Ok(entries) = fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            if String::from_utf8_lossy(&cmdline).contains(marker) {
                return true;
            }
        }
        false
    }

    #[test]
    fn scope_handle_kill_is_bounded_with_hanging_systemctl() {
        let dir = create_temp_dir("peergent-fake-systemctl-").unwrap();
        let fake = dir.path.join("systemctl");
        fs::write(&fake, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let handle = ScopeHandle::new(fake, "peergent-test.scope".to_string(), "/tmp".to_string());
        let started = Instant::now();
        assert!(!handle.kill());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "bounded kill took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn scope_handle_kills_detached_setsid_scope_member() {
        let diag = diagnose(&ResourceLimits::default());
        if !diag.available {
            eprintln!("skipping scope integration test: {}", diag.reason);
            return;
        }
        let systemd_run = resolve_systemd_run().unwrap();
        let systemctl = resolve_systemctl().unwrap();
        let runtime_dir = format!("/run/user/{}", getuid().as_raw());
        let unit = format!("peergent-unit-{}.scope", uuid::Uuid::new_v4().simple());
        let marker = format!(
            "peergent-scope-marker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let script =
            format!("setsid /bin/sh -c 'sleep 30; true' {marker} >/dev/null 2>&1 & exit 0");
        let command = vec!["/bin/sh".to_string(), "-c".to_string(), script];
        let args = systemd_scope_args(&unit, &ResourceLimits::default(), 10, &command);
        let outcome = run_bounded(
            &systemd_run,
            &args,
            &[("XDG_RUNTIME_DIR", runtime_dir.as_str())],
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(outcome, BoundedRun::Exited { status, .. } if status.success()));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !proc_cmdline_contains(&marker) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            proc_cmdline_contains(&marker),
            "detached setsid scope member was not observable"
        );
        let handle = ScopeHandle::new(systemctl, unit.clone(), runtime_dir);
        assert!(handle.kill(), "scope kill failed");
        let deadline = Instant::now() + Duration::from_secs(2);
        while proc_cmdline_contains(&marker) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !proc_cmdline_contains(&marker),
            "detached scope member survived scope kill"
        );
    }

    #[test]
    fn probe_containment_reports_closed_reasons_for_injected_tools() {
        let invalid = ResourceLimits {
            memory_mib: 1,
            ..ResourceLimits::default()
        };
        let (diag, _, _) = probe_containment(&invalid, None, None, "/tmp".to_string());
        assert_eq!(diag.reason, "invalid_limits");
        assert!(!diag.enforced);

        let limits = ResourceLimits::default();
        let (diag, _, _) = probe_containment(&limits, None, None, "/tmp".to_string());
        assert_eq!(diag.reason, "systemd_run_missing");
        let (diag, _, _) = probe_containment(
            &limits,
            Some(PathBuf::from("/usr/bin/true")),
            None,
            "/tmp".to_string(),
        );
        assert_eq!(diag.reason, "systemctl_missing");
        let missing_runtime = "/definitely/missing-runtime-dir";
        let (diag, _, _) = probe_containment(
            &limits,
            Some(PathBuf::from("/usr/bin/true")),
            Some(PathBuf::from("/usr/bin/true")),
            missing_runtime.to_string(),
        );
        assert!(
            diag.reason == "systemd_user_unavailable" || diag.reason == "cgroup_v2_unavailable",
            "unexpected missing-runtime reason: {}",
            diag.reason
        );

        let dir = create_temp_dir("peergent-fake-systemd-run-").unwrap();
        let runtime_dir = dir.path.join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();
        let fake = dir.path.join("systemd-run-ok");
        fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let (diag, _, _) = probe_containment(
            &limits,
            Some(fake.clone()),
            Some(PathBuf::from("/usr/bin/true")),
            runtime_dir.to_string_lossy().into_owned(),
        );
        let controllers =
            fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
        let has_controllers = ["memory", "cpu", "pids"]
            .iter()
            .all(|needed| controllers.split_whitespace().any(|item| item == *needed));
        if has_controllers {
            assert_eq!(diag.reason, "ok");
            assert!(diag.enforced);
        } else {
            assert_eq!(diag.reason, "cgroup_v2_unavailable");
        }

        let failing = dir.path.join("systemd-run-fail");
        fs::write(
            &failing,
            "#!/bin/sh\necho 'Failed to connect to bus: No such file' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
        let (diag, _, _) = probe_containment(
            &limits,
            Some(failing),
            Some(PathBuf::from("/usr/bin/true")),
            runtime_dir.to_string_lossy().into_owned(),
        );
        if has_controllers {
            assert_eq!(diag.reason, "systemd_user_unavailable");
            assert!(!diag.enforced);
        }
    }

    #[test]
    fn classify_bwrap_failure_keeps_apparmor_attribution_and_remediation() {
        let (reason, detail, remediation, userns) = classify_bwrap_failure(
            "setting up uid map: Permission denied",
            Some(true),
            "absent",
            "/usr/bin/bwrap",
        );
        assert_eq!(reason, "userns_unavailable");
        assert_eq!(userns, Some(false));
        assert!(detail.contains("no bwrap AppArmor profile"));
        assert!(remediation.contains("contrib/apparmor/bwrap"));
        assert!(!remediation.contains("sysctl -w"));
        let (reason, _, remediation, _) = classify_bwrap_failure(
            "bwrap: unknown option --size",
            Some(true),
            "present",
            "/usr/bin/bwrap",
        );
        assert_eq!(reason, "bwrap_flags_unsupported");
        assert!(remediation.contains(">= 0.9.0"));
        let (reason, _, _, _) = classify_bwrap_failure(
            "some other error",
            Some(false),
            "not_applicable",
            "/usr/bin/bwrap",
        );
        assert_eq!(reason, "probe_failed");
    }
}
