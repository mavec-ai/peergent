//! Ephemeral workspace and child-environment isolation for ACP runs.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use crate::error::AcpError;

/// Private per-run workspace directory under the system temp dir, removed on drop.
pub(crate) struct Workspace {
    path: PathBuf,
}

impl Workspace {
    /// Create `peergent-acp-<uuid>` (0700 on Unix) with a `tmp/` subdirectory and
    /// return its canonical path (macOS `/var` vs `/private/var` resolved so `PWD`,
    /// `TMPDIR`, and `session/new` cwd agree).
    pub(crate) fn create() -> Result<Self, AcpError> {
        let base = std::env::temp_dir();
        let path = base.join(format!("peergent-acp-{}", uuid::Uuid::new_v4().simple()));
        create_private_dir(&path).map_err(|err| AcpError::Workspace(err.to_string()))?;
        let tmp = path.join("tmp");
        if let Err(err) = create_private_dir(&tmp) {
            let _ = std::fs::remove_dir_all(&path);
            return Err(AcpError::Workspace(err.to_string()));
        }
        let canonical = match std::fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&path);
                return Err(AcpError::Workspace(err.to_string()));
            }
        };
        // Build the removing guard only after all fallible setup succeeded.
        Ok(Self { path: canonical })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub(crate) fn tmp_dir(&self) -> PathBuf {
        self.path.join("tmp")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Build the child environment: inherit the parent environment (OsString-safe) minus
/// every `PEERGENT_*` variable and `PEERGENT` itself, plus legacy `TENSORD_*`/`TENSORD`
/// names (scrub-only defense in depth for users upgrading from the former name; no
/// `TENSORD_*` variable is read anywhere), and override `TMPDIR`/`TMP`/`TEMP` to
/// `<workspace>/tmp` and `PWD` to `<workspace>`.
pub(crate) fn filtered_child_env<I>(parent: I, workspace: &Path) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut out = Vec::new();
    for (key, value) in parent {
        // Normalize to ASCII upper case before matching: Windows environment variable
        // names are case-insensitive and Peergent's own lookups would find e.g.
        // `peergent_passphrase`, so mixed/lower-case spellings must be stripped too.
        // Legacy `TENSORD_*` names are stripped as well (never read) so an upgrading
        // user with old variables still exported does not leak them to the harness.
        // On Unix this only removes additional case variants, which is harmless.
        let upper = key.to_string_lossy().to_ascii_uppercase();
        let secret_prefix = upper == "PEERGENT"
            || upper.starts_with("PEERGENT_")
            || upper == "TENSORD"
            || upper.starts_with("TENSORD_");
        if secret_prefix {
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

    fn os(value: &str) -> OsString {
        OsString::from(value)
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
            (os("TENSORD"), os("legacy-exact")),
            (os("TENSORD_PASSPHRASE"), os("legacy-secret")),
            (os("TENSORD_DATA_DIR"), os("/home/user/.tensord")),
            (os("tensord_passphrase"), os("legacy-lowercase-secret")),
            (os("Tensord_Api_Key"), os("legacy-mixed-secret")),
            (os("Peergent_Data_Dir"), os("/lowercase-data")),
            (os("PEERGENTISH"), os("kept")),
            (os("TENSORDISH"), os("kept")),
            (os("PATH"), os("/usr/bin")),
            (os("HOME"), os("/home/user")),
            (os("ANTHROPIC_API_KEY"), os("provider-key")),
            (os("TMPDIR"), os("/var/folders/old")),
            (os("TMP"), os("/tmp-old")),
            (os("TEMP"), os("/temp-old")),
            (os("PWD"), os("/home/user/project")),
        ];
        let env: std::collections::BTreeMap<OsString, OsString> =
            filtered_child_env(parent, workspace).into_iter().collect();
        for removed in [
            "PEERGENT_PASSPHRASE",
            "PEERGENT_DATA_DIR",
            "PEERGENT_REVIEWER_API_KEY",
            "PEERGENT",
            "peergent_passphrase",
            "TENSORD",
            "TENSORD_PASSPHRASE",
            "TENSORD_DATA_DIR",
            "tensord_passphrase",
            "Tensord_Api_Key",
            "Peergent_Data_Dir",
        ] {
            assert!(!env.contains_key(&os(removed)), "{removed} leaked");
        }
        assert_eq!(env.get(&os("PEERGENTISH")), Some(&os("kept")));
        assert_eq!(env.get(&os("TENSORDISH")), Some(&os("kept")));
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
        let weird_key = OsString::from_vec(vec![b'X', 0xff, 0xfe]);
        let weird_value = OsString::from_vec(vec![0xff, b'v']);
        let parent = vec![
            (weird_key.clone(), weird_value.clone()),
            (
                OsString::from_vec(b"PEERGENT_PASS\xff".to_vec()),
                os("hidden"),
            ),
            (
                OsString::from_vec(b"TENSORD_OLD\xff".to_vec()),
                os("hidden-legacy"),
            ),
        ];
        let env = filtered_child_env(parent, Path::new("/tmp/ws"));
        assert!(env.contains(&(weird_key, weird_value)));
        assert!(env.iter().all(|(key, _)| {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            !upper.starts_with("PEERGENT_") && !upper.starts_with("TENSORD_")
        }));
    }

    #[test]
    fn workspace_is_private_named_peergent_acp_and_removed_on_drop() {
        let workspace = Workspace::create().unwrap();
        let path = workspace.path().to_path_buf();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("peergent-acp-"), "{name}");
        assert!(path.is_absolute());
        assert!(path.join("tmp").is_dir());
        assert_eq!(workspace.tmp_dir(), path.join("tmp"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "workspace mode {mode:o}");
            let tmp_mode = std::fs::metadata(path.join("tmp"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(tmp_mode, 0o700, "tmp mode {tmp_mode:o}");
        }
        // Canonical path should not contain a symlinked temp dir component mismatch.
        assert_eq!(path, std::fs::canonicalize(&path).unwrap());
        drop(workspace);
        assert!(!path.exists(), "workspace must be removed on drop");
    }
}
