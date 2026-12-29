//! Ephemeral workspace and launch-control directories for ACP runs.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use crate::error::AcpError;

const STALE_WORKSPACE_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const WORKSPACE_PREFIX: &str = "peergent-acp-";
const CONTROL_PREFIX: &str = "peergent-acp-ctl-";

#[cfg(unix)]
fn private_dir_builder() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn private_dir_builder() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    private_dir_builder().create(path)
}

/// Force-remove a directory tree without following symlinks and while restoring
/// owner permissions on directories a harness may have chmodded to 000.
pub(crate) fn remove_tree_force(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() || file_type.is_file() {
        return fs::remove_file(path);
    }
    if file_type.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let _ = remove_tree_force(&entry.path());
            }
        }
        return fs::remove_dir(path);
    }
    Ok(())
}

fn sweep_stale_temp_dirs() {
    let base = std::env::temp_dir();
    let Ok(entries) = fs::read_dir(&base) else {
        return;
    };
    let now = SystemTime::now();
    let Some(uid) = current_uid() else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(WORKSPACE_PREFIX) && !name.starts_with(CONTROL_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || path_uid(&meta) != Some(uid) {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age >= STALE_WORKSPACE_AGE {
            let _ = remove_tree_force(&path);
        }
    }
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    Some(rustix::process::getuid().as_raw())
}

#[cfg(not(unix))]
fn current_uid() -> Option<u32> {
    None
}

#[cfg(unix)]
fn path_uid(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.uid())
}

#[cfg(not(unix))]
fn path_uid(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Private per-run workspace under the system temp dir, removed on drop.
pub(crate) struct Workspace {
    path: PathBuf,
}

impl Workspace {
    /// Create `peergent-acp-<uuid>` (0700) with `home/`, `work/`, `tmp/`
    /// subdirectories and return its canonical path.
    pub(crate) fn create() -> Result<Self, AcpError> {
        sweep_stale_temp_dirs();
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "{WORKSPACE_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        create_private_dir(&path).map_err(|err| AcpError::Workspace(err.to_string()))?;
        for sub in ["home", "work", "tmp"] {
            if let Err(err) = create_private_dir(&path.join(sub)) {
                let _ = remove_tree_force(&path);
                return Err(AcpError::Workspace(err.to_string()));
            }
        }
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(err) => {
                let _ = remove_tree_force(&path);
                return Err(AcpError::Workspace(err.to_string()));
            }
        };
        Ok(Self { path: canonical })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn home_path(&self) -> PathBuf {
        self.path.join("home")
    }

    #[cfg(test)]
    pub(crate) fn work_path(&self) -> PathBuf {
        self.path.join("work")
    }

    #[cfg(test)]
    pub(crate) fn tmp_dir(&self) -> PathBuf {
        self.path.join("tmp")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = remove_tree_force(&self.path);
    }
}

/// Private launch-control directory (proxy socket/token, synthetic etc files,
/// seccomp filter) kept outside the writable workspace and removed on drop.
pub(crate) struct LaunchControl {
    path: PathBuf,
}

impl LaunchControl {
    pub(crate) fn create() -> Result<Self, AcpError> {
        sweep_stale_temp_dirs();
        let base = std::env::temp_dir();
        let path = base.join(format!("{CONTROL_PREFIX}{}", uuid::Uuid::new_v4().simple()));
        create_private_dir(&path).map_err(|err| AcpError::Workspace(err.to_string()))?;
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(err) => {
                let _ = remove_tree_force(&path);
                return Err(AcpError::Workspace(err.to_string()));
            }
        };
        Ok(Self { path: canonical })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for LaunchControl {
    fn drop(&mut self) {
        let _ = remove_tree_force(&self.path);
    }
}

/// Test-support-only legacy environment inheritance (drops `PEERGENT_*`,
/// overrides temp/PWD). Never used by the production sandboxed runtime.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn filtered_child_env<I>(
    parent: I,
    workspace: &Path,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    use std::ffi::OsString;
    let mut out = Vec::new();
    for (key, value) in parent {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper == "PEERGENT" || upper.starts_with("PEERGENT_") {
            continue;
        }
        if matches!(upper.as_str(), "TMPDIR" | "TMP" | "TEMP" | "PWD") {
            continue;
        }
        out.push((key, value));
    }
    let tmp = workspace.join("tmp");
    for key in ["TMPDIR", "TMP", "TEMP"] {
        out.push((OsString::from(key), tmp.as_os_str().to_os_string()));
    }
    out.push((OsString::from("PWD"), workspace.as_os_str().to_os_string()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(value: &str) -> std::ffi::OsString {
        std::ffi::OsString::from(value)
    }

    #[test]
    fn child_env_drops_peergent_vars_keeps_others_and_overrides_paths() {
        let workspace = Path::new("/tmp/peergent-acp-test");
        let parent = vec![
            (os("PEERGENT_PASSPHRASE"), os("secret")),
            (os("PEERGENT_DATA_DIR"), os("/home/user/.peergent")),
            (os("PEERGENT_REVIEWER_API_KEY"), os("key")),
            (os("PEERGENT"), os("exact")),
            (os("peergent_passphrase"), os("lowercase-secret")),
            (os("Peergent_Data_Dir"), os("/lowercase-data")),
            (os("PEERGENTISH"), os("kept")),
            (os("PATH"), os("/usr/bin")),
            (os("HOME"), os("/home/user")),
            (os("ANTHROPIC_API_KEY"), os("provider-key")),
            (os("TMPDIR"), os("/var/folders/old")),
            (os("TMP"), os("/tmp-old")),
            (os("TEMP"), os("/temp-old")),
            (os("PWD"), os("/home/user/project")),
        ];
        let env: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
            filtered_child_env(parent, workspace).into_iter().collect();
        for removed in [
            "PEERGENT_PASSPHRASE",
            "PEERGENT_DATA_DIR",
            "PEERGENT_REVIEWER_API_KEY",
            "PEERGENT",
            "peergent_passphrase",
            "Peergent_Data_Dir",
        ] {
            assert!(!env.contains_key(&os(removed)), "{removed} leaked");
        }
        assert_eq!(env.get(&os("PEERGENTISH")), Some(&os("kept")));
        assert_eq!(env.get(&os("PATH")), Some(&os("/usr/bin")));
        assert_eq!(env.get(&os("HOME")), Some(&os("/home/user")));
        assert_eq!(env.get(&os("ANTHROPIC_API_KEY")), Some(&os("provider-key")));
        let want_tmp = os("/tmp/peergent-acp-test/tmp");
        assert_eq!(env.get(&os("TMPDIR")), Some(&want_tmp));
        assert_eq!(env.get(&os("TMP")), Some(&want_tmp));
        assert_eq!(env.get(&os("TEMP")), Some(&want_tmp));
        assert_eq!(env.get(&os("PWD")), Some(&os("/tmp/peergent-acp-test")));
    }

    #[cfg(unix)]
    #[test]
    fn child_env_preserves_non_utf8_os_strings() {
        use std::os::unix::ffi::OsStringExt;
        let weird_key = std::ffi::OsString::from_vec(vec![b'X', 0xff, 0xfe]);
        let weird_value = std::ffi::OsString::from_vec(vec![0xff, b'v']);
        let parent = vec![
            (weird_key.clone(), weird_value.clone()),
            (
                std::ffi::OsString::from_vec(b"PEERGENT_PASS\xff".to_vec()),
                os("hidden"),
            ),
        ];
        let env = filtered_child_env(parent, Path::new("/tmp/ws"));
        assert!(env.contains(&(weird_key, weird_value)));
        assert!(env.iter().all(|(key, _)| {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            !upper.starts_with("PEERGENT_")
        }));
    }

    #[test]
    fn workspace_is_private_named_peergent_acp_and_removed_on_drop() {
        let workspace = Workspace::create().unwrap();
        let path = workspace.path().to_path_buf();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("peergent-acp-"), "{name}");
        assert!(path.is_absolute());
        for dir in [
            workspace.home_path(),
            workspace.work_path(),
            workspace.tmp_dir(),
        ] {
            assert!(dir.is_dir());
            assert_eq!(dir.parent().unwrap(), path);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "workspace mode {mode:o}");
            let home_mode = fs::metadata(workspace.home_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(home_mode, 0o700, "home mode {home_mode:o}");
        }
        assert_eq!(path, fs::canonicalize(&path).unwrap());
        drop(workspace);
        assert!(!path.exists(), "workspace must be removed on drop");
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_removes_write_protected_nested_directories() {
        let workspace = Workspace::create().unwrap();
        let path = workspace.path().to_path_buf();
        let nested = workspace.work_path().join("locked/inner");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("secret"), b"data").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(nested.parent().unwrap(), fs::Permissions::from_mode(0o000)).unwrap();
        drop(workspace);
        assert!(!path.exists(), "locked workspace must still be removed");
    }

    #[test]
    fn launch_control_is_private_outside_workspace_and_removed() {
        let workspace = Workspace::create().unwrap();
        let control = LaunchControl::create().unwrap();
        assert_ne!(workspace.path(), control.path());
        assert!(!control.path().starts_with(workspace.path()));
        let name = control
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(name.starts_with("peergent-acp-ctl-"), "{name}");
        let path = control.path().to_path_buf();
        drop(control);
        assert!(!path.exists());
    }
}
