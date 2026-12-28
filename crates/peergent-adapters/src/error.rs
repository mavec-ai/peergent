use std::path::Path;

/// Sanitized merge/parse failure: never carries source content or snippets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeError {
    pub kind: &'static str,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

/// Adapter errors with sanitized messages (no file contents, no parser snippets).
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("io error: {0}")]
    Io(String),
    #[error("invalid {kind} in {path}{location}")]
    InvalidConfig {
        kind: &'static str,
        path: String,
        location: String,
    },
    #[error("unsafe path: {path}: {detail}")]
    UnsafePath { path: String, detail: String },
    #[error("home directory is missing or not a directory: {0}")]
    MissingHome(String),
    #[error("invalid binary: {0}")]
    InvalidBinary(String),
    #[error("unsupported agent: {0}")]
    UnsupportedAgent(String),
    #[error("staging failed: {0}")]
    StageFailed(String),
    #[error("setup failed: {0}")]
    CommitFailed(String),
    #[error(
        "rollback failed for backup root {backup_root}: originals remaining in backup [{remaining_in_backup}]; already restored [{restored}]: {detail}"
    )]
    RollbackFailed {
        backup_root: String,
        remaining_in_backup: String,
        restored: String,
        detail: String,
    },
}

impl AdapterError {
    pub fn invalid_config(
        kind: &'static str,
        path: &Path,
        line: Option<usize>,
        column: Option<usize>,
    ) -> Self {
        let location = match (line, column) {
            (Some(line), Some(column)) => format!(" (line {line}, column {column})"),
            (Some(line), None) => format!(" (line {line})"),
            _ => String::new(),
        };
        Self::InvalidConfig {
            kind,
            path: crate::paths::display_safe_path(path),
            location,
        }
    }
}
