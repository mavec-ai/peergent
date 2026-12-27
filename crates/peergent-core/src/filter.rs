use std::sync::OnceLock;

use regex::Regex;

use crate::envelope::{MAX_PARTS, Part};

/// Deterministic limits applied to every draft before any model sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecheckConfig {
    pub max_text_chars: usize,
    pub max_parts: usize,
    pub max_file_bytes: u64,
}

impl Default for PrecheckConfig {
    fn default() -> Self {
        Self {
            max_text_chars: 8_000,
            max_parts: MAX_PARTS,
            max_file_bytes: 10 * 1024 * 1024,
        }
    }
}

/// Result of deterministic precheck. Any violation blocks the draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Precheck {
    pub violations: Vec<String>,
    pub contains_link: bool,
}

impl Precheck {
    /// True when there are no violations.
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

fn link_regex() -> &'static Regex {
    static LINK: OnceLock<Regex> = OnceLock::new();
    LINK.get_or_init(|| Regex::new(r"(?i)https?://[^\s]+").expect("link regex is valid"))
}

fn secret_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"sk-[A-Za-z0-9_-]{20,}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
        ]
        .iter()
        .map(|pattern| Regex::new(pattern).expect("secret regex is valid"))
        .collect()
    })
}

/// True when `text` contains an `http://` or `https://` URL.
pub fn contains_link(text: &str) -> bool {
    link_regex().is_match(text)
}

/// Deterministic precheck over the parts of a draft.
///
/// Blocks empty drafts, oversized content, malformed file parts, and text that
/// matches known credential patterns. Returns whether the draft contains links
/// so downstream policy can apply link rules.
pub fn precheck_parts(parts: &[Part], cfg: &PrecheckConfig) -> Precheck {
    let mut violations = Vec::new();
    let mut contains_any_link = false;

    if parts.is_empty() {
        violations.push("draft has no parts".to_string());
    }
    if parts.len() > cfg.max_parts {
        violations.push(format!(
            "draft has {} parts (max {})",
            parts.len(),
            cfg.max_parts
        ));
    }

    let mut total_text = 0usize;
    let mut file_count = 0usize;
    let mut has_non_empty_text = false;

    for part in parts {
        match part {
            Part::Text { text } => {
                let chars = text.chars().count();
                total_text = total_text.saturating_add(chars);
                if !text.trim().is_empty() {
                    has_non_empty_text = true;
                }
                if contains_link(text) {
                    contains_any_link = true;
                }
                for (index, regex) in secret_patterns().iter().enumerate() {
                    if regex.is_match(text) {
                        violations.push(format!("possible secret detected (pattern #{index})"));
                        break;
                    }
                }
            }
            Part::File {
                name,
                sha256,
                mime,
                size,
            } => {
                file_count += 1;
                if name.trim().is_empty() {
                    violations.push("file part has an empty name".to_string());
                }
                if name.chars().count() > 255 {
                    violations.push("file name exceeds 255 characters".to_string());
                }
                if mime.trim().is_empty() {
                    violations.push(format!("file '{name}' has an empty mime type"));
                } else if mime.chars().count() > crate::envelope::MAX_FILE_MIME_CHARS
                    || !mime.chars().all(|ch| ch == ' ' || ch.is_ascii_graphic())
                {
                    violations.push(format!("file '{name}' has an invalid mime type"));
                }
                if *size > cfg.max_file_bytes {
                    violations.push(format!(
                        "file '{name}' is {size} bytes (max {})",
                        cfg.max_file_bytes
                    ));
                }
                if !is_sha256_hex(sha256) {
                    violations.push(format!("file '{name}' sha256 must be 64 hex characters"));
                }
            }
        }
    }

    if file_count > 10 {
        violations.push(format!("draft has {file_count} file parts (max 10)"));
    }
    if file_count == 0 && !has_non_empty_text && !parts.is_empty() {
        violations.push("draft has no non-empty content".to_string());
    }
    if total_text > cfg.max_text_chars {
        violations.push(format!(
            "draft text is {total_text} characters (max {})",
            cfg.max_text_chars
        ));
    }

    Precheck {
        violations,
        contains_link: contains_any_link,
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
