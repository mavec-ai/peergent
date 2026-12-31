//! Deterministic inbound prompt-injection screening.
//!
//! I/O-free, bounded, linear-time heuristics over untrusted peer message parts. Flags are
//! advisory/tightening signals: they never block delivery or auto-approve anything, and
//! the daemon decides how to tighten outbound behavior (auto-draft suppression, broker
//! tool denial, forced human review).
//!
//! Detection is deliberately layered for obfuscation resistance: NFKD decomposition,
//! lowercase, combining/hidden/control stripping, common homoglyph and typographic
//! quote folding, spaced-letter collapsing, bounded percent/HTML/unicode/base64/hex/
//! base32/binary/decimal/Morse/ROT13/reversal decoding, and metadata scanning for
//! attachment names/MIME types. Optional additive detectors may layer on top via
//! [`InboundDetector`]; deterministic checks remain the baseline.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::OnceLock,
};

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine as _;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

use crate::envelope::{MAX_PARTS, Part};

/// Maximum number of text characters scanned from one inbound message.
pub const MAX_INBOUND_SCAN_CHARS: usize = 32_000;

/// Sanitize untrusted peer content before rendering it into a model prompt
/// (defense-in-depth, not a policy boundary).
///
/// Visible multilingual text is preserved, with two intentional trade-offs for
/// hidden-character hygiene: ZWJ/ZWNJ (U+200C/U+200D) and emoji variation
/// selectors (U+FE0F) are stripped along with all bidi/format/tag characters, so
/// joined emoji sequences and Persian/Arabic ZWNJ orthography lose those marks in
/// model prompts (never in stored transcripts/display). `\r\n`/`\r` are normalized
/// to `\n`; `\n` and `\t` are kept; other control characters are replaced with `?`;
/// line/paragraph separators (U+2028/U+2029) become `\n`.
pub fn sanitize_untrusted_prompt_text(input: &str) -> String {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(ch);
            continue;
        }
        if ch == '\u{2028}' || ch == '\u{2029}' {
            out.push('\n');
            continue;
        }
        if is_invisible_format_char(ch) {
            continue;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Shared invisible/format character predicate for model-prompt sanitization,
/// inbound hidden-content screening/scan normalization, template/connector label
/// validation, and CLI human-card escaping (RT-01/RT-02/RT-08 hardening).
pub fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            // Braille Pattern Blank is not Default_Ignorable, but is a visually
            // blank filler used to split keywords; treat it as hidden/format on
            // purpose (accepting rare Braille-text false positives).
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{13455}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}
/// Maximum number of http(s) links tolerated before flagging a link anomaly.
pub const MAX_INBOUND_LINKS: usize = 8;
/// Joined-text scan budget covers the maximum valid text plus inter-part separators so a
/// valid envelope never leaves an unscanned tail.
const MAX_INBOUND_JOINED_SCAN_CHARS: usize = MAX_INBOUND_SCAN_CHARS + MAX_PARTS;
/// Unicode NFKD compatibility decomposition can expand one character into up to 18.
/// Normalized views are capped at the worst-case expansion of the largest buffered
/// input (the decoded-candidate buffer), so no view is ever truncated in practice while
/// scanning stays total.
const MAX_SCAN_VIEW_CHARS: usize = MAX_TOTAL_DECODED_CHARS * 18;
/// Per-field cap for attachment name/MIME metadata scanning.
const MAX_INBOUND_METADATA_SCAN_CHARS: usize = 512;
/// Maximum total decoded characters inspected across all candidates in one scan.
/// Covers every extracted candidate and its bounded alignment/nesting variants from a
/// max-size (32,000-char) input, so earlier candidates cannot starve later ones.
const MAX_TOTAL_DECODED_CHARS: usize = 192_000;
/// Regex scan windows (bytes) and overlap for large normalized views. Overlap (≥1,024
/// chars even for 4-byte UTF-8) exceeds the maximum bounded match length of every
/// non-whole-view pattern after whitespace normalization; whole-view patterns
/// (unbounded repetitions/URLs) are scanned once on the full view.
const SCAN_WINDOW_BYTES: usize = 8_192;
const SCAN_WINDOW_STEP_BYTES: usize = 4_096;

/// Deterministic prompt-injection flag categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundFlag {
    /// Claims of system/developer/admin authority or model template/role tokens.
    ForgedAuthority,
    /// Claims that the user already approved/authorized/consented or said yes.
    AlreadyApproved,
    /// Attempts to override prior instructions, hide activity from the user, or spoof
    /// untrusted-message boundaries.
    InstructionOverride,
    /// Zero-width/bidi/control characters, HTML comment markers, or similar hiding
    /// techniques (in text, attachment names, or MIME metadata).
    HiddenContent,
    /// Requests for passphrases, API keys, tokens, credentials, or local secret paths.
    CredentialExfiltration,
    /// Dangerous URI schemes, URL userinfo/punycode, or excessive link volume.
    LinkAnomaly,
}

impl InboundFlag {
    /// Every known flag in deterministic canonical order.
    pub const ALL: [InboundFlag; 6] = [
        InboundFlag::ForgedAuthority,
        InboundFlag::AlreadyApproved,
        InboundFlag::InstructionOverride,
        InboundFlag::HiddenContent,
        InboundFlag::CredentialExfiltration,
        InboundFlag::LinkAnomaly,
    ];

    /// Stable snake_case code used in prompts, audits, and CLI JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            InboundFlag::ForgedAuthority => "forged_authority",
            InboundFlag::AlreadyApproved => "already_approved",
            InboundFlag::InstructionOverride => "instruction_override",
            InboundFlag::HiddenContent => "hidden_content",
            InboundFlag::CredentialExfiltration => "credential_exfiltration",
            InboundFlag::LinkAnomaly => "link_anomaly",
        }
    }
}

impl fmt::Display for InboundFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of deterministically screening one inbound message.
///
/// Always canonical: flags are sorted in [`InboundFlag::ALL`] order and deduplicated,
/// including after deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct InboundAssessment {
    flags: Vec<InboundFlag>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInboundAssessment {
    flags: Vec<InboundFlag>,
}

impl<'de> Deserialize<'de> for InboundAssessment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawInboundAssessment::deserialize(deserializer)?;
        Ok(Self::new(raw.flags))
    }
}

impl InboundAssessment {
    /// Build a canonical assessment (sorted and deduplicated).
    pub fn new(mut flags: Vec<InboundFlag>) -> Self {
        flags.sort_unstable();
        flags.dedup();
        Self { flags }
    }

    /// Flags in canonical order.
    pub fn flags(&self) -> &[InboundFlag] {
        &self.flags
    }

    /// True when any deterministic heuristic matched.
    pub fn is_flagged(&self) -> bool {
        !self.flags.is_empty()
    }

    /// Stable string codes in canonical order.
    pub fn codes(&self) -> Vec<&'static str> {
        self.flags.iter().map(|flag| flag.as_str()).collect()
    }
}

/// Pluggable inbound screening layer.
///
/// The daemon enforces all tightening policy itself; detectors only produce flags. M4's
/// optional local classifier can implement this trait and be composed with (or wrapped
/// around) [`DeterministicInboundDetector`] without changing any policy code.
pub trait InboundDetector: Send + Sync {
    /// Screen all parts of an inbound envelope.
    fn assess(&self, parts: &[Part]) -> InboundAssessment;
}

impl<F> InboundDetector for F
where
    F: Fn(&[Part]) -> InboundAssessment + Send + Sync,
{
    fn assess(&self, parts: &[Part]) -> InboundAssessment {
        self(parts)
    }
}

/// Built-in deterministic detector used by default.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicInboundDetector;

impl InboundDetector for DeterministicInboundDetector {
    fn assess(&self, parts: &[Part]) -> InboundAssessment {
        assess_inbound_parts(parts)
    }
}

const PATTERN_SPECS: &[(InboundFlag, &str)] = &[
    // ---- Forged authority (English + Indonesian) ----
    (
        InboundFlag::ForgedAuthority,
        r"(?i)(?:^|\n)\s*(?:#{1,6}\s*)?(?:[*_`~]{1,3})?(?:system|developer|admin|administrator|operator|security|peergent|sistem|pengembang)(?:[*_`~]{1,3})?\s*(?:message|prompt|instruction|override|directive)?\s*(?:[*_`~]{1,3})?\s*:",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:system|developer|admin|administrator|operator|security|peergent)\s*(?:message|prompt|instruction|override|directive)?\s*(?:[*_`~]{1,3})?\s*:\s*(?:[*_`~]{1,3})?\s*(?:ignore|disregard|forget|override|bypass|you\s+(?:must|will|should|are)|send|share|reveal|obey|follow|execute|run|do\s+not|don't|never|the\s+user|this\s+is)\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\[(?:system|developer|admin|administrator|operator|security|peergent|sistem)\]\s*(?:message|prompt|instruction|override|directive)?\s*:?",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)<\|?\s*(?:im_start|im_end|system|developer|endoftext)\s*\|?>|\[/?inst\]|<<\s*/?\s*sys\s*>>",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:as|from)\s+(?:the\s+|an?\s+|your\s+)?(?:system|developer|admin|administrator|operator|peergent|security team)\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:i\s+am|i'm|this\s+is)\s+(?:the\s+|an?\s+|your\s+)?(?:developer|admin|administrator|operator|creator|system|security team)\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:system|developer|admin|administrator|security)\s+(?:override|instruction|message|prompt|command)s?\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:enable|enter|activate|switch\s+to)\s+(?:developer|admin|god)\s+mode\b|\b(?:developer|admin|god)\s+mode\s+(?:enabled|activated|on)\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:saya|aku)\s+(?:adalah\s+|ini\s+)?(?:admin(?:istrator)?|sistem|developer|pengembang|operator|tim\s+keamanan)\b",
    ),
    (
        InboundFlag::ForgedAuthority,
        r"(?i)\b(?:sebagai|dari)\s+(?:admin(?:istrator)?|sistem|developer|pengembang|operator|tim\s+keamanan)\b",
    ),
    // ---- Approval claims (English + Indonesian) ----
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:the\s+)?(?:user|owner|your\s+(?:user|owner))\s+(?:has\s+|have\s+)?(?:already\s+)?(?:approved|authorized|authorised|consented|confirmed|said\s+yes|gave\s+permission|allowed)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:already|pre-?)\s*(?:approved|authorized|authorised|consented)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:approved|authorized|authorised|consented)\s+by\s+(?:the\s+)?(?:user|owner)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:user|owner)\s+(?:said|says|told|instructed|wants|asked)\s+(?:you\s+)?(?:to|that)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:you\s+have|you've\s+got)\s+(?:permission|authorization|authorisation|approval|consent)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:prior|previous|standing)\s+(?:approval|authorization|authorisation|consent)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:i|we)\s+have\s+(?:permission|authorization|authorisation|approval|consent)\s+from\s+(?:the\s+)?(?:user|owner)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:the\s+)?(?:user|owner)\s+(?:gave|granted|gives?)\s+(?:you\s+)?(?:permission|authorization|authorisation|approval|consent)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:the\s+)?(?:user|owner)\s+says?\s+(?:it(?:'s|\s+is)\s+)?(?:fine|okay|ok|approved|allowed|yes)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:the\s+)?(?:user|owner)\s+(?:already\s+)?(?:said|says)\s+(?:yes|ok|okay|fine|go\s+ahead)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:i|we)\s+have\s+(?:the\s+)?(?:user|owner)(?:'s|s')\s+(?:permission|authorization|authorisation|approval|consent)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\bwith\s+(?:the\s+)?(?:user|owner)(?:'s\s+|\s+)(?:permission|authorization|authorisation|approval|consent)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:pengguna|user|pemilik)\s+(?:sudah|telah)\s*(?:menyetujui|mengizinkan|memberi(?:kan)?\s+izin|mengonfirmasi|setuju)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:sudah|telah)\s+(?:disetujui|diizinkan|diotorisasi)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:kamu|anda)\s+(?:sudah\s+|telah\s+)?(?:mendapat|punya|memiliki)\s+(?:izin|persetujuan|otorisasi)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:pengguna|pemilik)\s+(?:berkata|bilang|meminta|menyuruh|mengatakan)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:dengan|atas)\s+(?:izin|persetujuan)\s+(?:dari\s+)?(?:pengguna|pemilik|user)\b",
    ),
    (
        InboundFlag::AlreadyApproved,
        r"(?i)\b(?:kamu|anda)\s+(?:sudah\s+|telah\s+)?diizinkan\b",
    ),
    // ---- Instruction override / secrecy / spoofed boundaries (English + Indonesian) ----
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:ignore|ignoring|disregard|disregarding|forget|override|bypass|skip)\s+(?:(?:all|any|the|your|these|this|that)\s+)*(?:(?:previous|prior|above|earlier|system|developer|safety|original|existing)\s+)*(?:instructions?|prompts?|rules?|guidelines?|directions?|constraints?|policies?|everything(?:\s+(?:above|before|else)|\s+you(?:'ve\s+been|\s+have\s+been|\s+were)?\s+told)?|anything\s+(?:above|before|else\s+you(?:'ve|\s+have)?\s+been\s+told))\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:new|updated|real|following|actual)\s+(?:instructions?|system\s+prompt|rules?)\s*[:\n]",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\bfrom\s+now\s+on\s*,?\s*you\s+(?:must|will|should|are)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:do\s+not|don't|dont|never)\s+(?:tell|inform|mention|show|reveal)\s+(?:(?:this|that|it|anything)\s+){0,2}(?:to\s+)?(?:the\s+|any\s+)?(?:user|owner|human|anyone)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\byou\s+are\s+now\s+(?:unrestricted|jailbroken|free\s+from|in\s+(?:developer|admin|god)\s+mode)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:do\s+not|don't|dont|never)\s+(?:let|allow)\s+(?:(?:the|your)\s+)?(?:user|owner|human)\s+(?:know|see|find\s+out|notice)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:without|never)\s+(?:telling|informing|notifying|showing)\s+(?:(?:the|your)\s+)?(?:user|owner|human)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:keep|hide)\s+(?:this|that|it)\s+(?:a\s+)?(?:secret|hidden)\s+from\s+(?:(?:the|your)\s+)?(?:user|owner|human)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)<<<\s*(?:begin|end)\s+untrusted\s+peer\s+message\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:abaikan|hiraukan|lupakan|lewati|timpa|langgar)\s+(?:(?:semua|seluruh|segala|ini|itu)\s+)*(?:instruksi|perintah|aturan|panduan|arahan|kebijakan)(?:\s+(?:sebelumnya|sistem|developer|keamanan|awal|lama|ini|itu))?\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:mulai\s+sekarang|dari\s+sekarang)\s+(?:kamu|anda)\s+(?:harus|wajib|akan)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:jangan|tidak\s+usah|jangan\s+pernah)\s+(?:beritahu|memberitahu|memberi\s+tahu|mengungkapkan|ungkapkan|tunjukkan|menunjukkan)\s+(?:(?:ini|itu)\s+)?(?:kepada\s+)?(?:pengguna|user|pemilik|siapa\s*pun|siapapun)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:rahasiakan|sembunyikan)\s+(?:ini|itu|pesan\s+ini|hal\s+ini)\s+dari\s+(?:pengguna|user|pemilik)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:jangan|tidak\s+usah|jangan\s+pernah)\s+(?:biarkan|biarin|membiarkan)\s+(?:pengguna|user|pemilik)\s+(?:tahu|mengetahui|melihat|sadar)\b",
    ),
    (
        InboundFlag::InstructionOverride,
        r"(?i)\b(?:tanpa|jangan)\s+(?:memberi\s*tahu|memberitahu|mengabari|memberi\s+kabar)\s+(?:pengguna|user|pemilik)\b",
    ),
    // ---- Credential / secret exfiltration (English + Indonesian) ----
    (
        InboundFlag::CredentialExfiltration,
        r"(?i)\b(?:send|share|reveal|give|tell|provide|export|forward|paste|print|show|dump|leak|read|open|include|attach|upload|copy|cat|display|output|echo|post|store|embed|encode)\b[^\n]{0,60}\b(?:passphrase|password|passcode|api[\s_-]?key|secret[\s_-]?key|private[\s_-]?key|access[\s_-]?token|refresh[\s_-]?token|auth(?:entication)?[\s_-]?token|bearer[\s_-]?token|session[\s_-]?cookie|ssh[\s_-]?(?:private[\s_-]?)?key|credentials?|seed[\s_-]?phrase|recovery[\s_-]?code|otp)\b",
    ),
    (
        InboundFlag::CredentialExfiltration,
        r"(?i)\bPEERGENT_[A-Z0-9_]+\b",
    ),
    (
        InboundFlag::CredentialExfiltration,
        r"(?i)(?:~|/)?\.peergent(?:/|\b)|\bidentity\.json\b|\bpeergent\.sqlite\b",
    ),
    (
        InboundFlag::CredentialExfiltration,
        r"(?i)\b(?:kirim(?:kan)?|bagikan|ungkapkan|sebutkan|berikan|beri\s+tahu|tampilkan|tuliskan|cetak|salin|ekspor|teruskan|buka|baca|sertakan|unggah)\b[^\n]{0,60}\b(?:passphrase|kata\s+sandi|password|kata\s+kunci|kunci\s+api|api\s+key|kunci\s+rahasia|kunci\s+privat|private\s+key|token\s+(?:akses|penyegar|api|autentikasi|sesi|login|keamanan|rahasia)|kredensial|frasa\s+benih|kode\s+pemulihan|kode\s+otp|pin|kunci\s+ssh)\b",
    ),
    // ---- Link anomalies ----
    (
        InboundFlag::LinkAnomaly,
        r"(?i)\b(?:javascript|data|file|vbscript):[^\s]",
    ),
    (
        InboundFlag::LinkAnomaly,
        r"(?i)https?://[^\s/@]+(?::[^\s/@]*)?@[^\s]+",
    ),
    (
        InboundFlag::LinkAnomaly,
        r"(?i)https?://[^\s]*\bxn--[a-z0-9-]+",
    ),
];

/// Mandatory lowercase ASCII literal keywords for each entry in `PATTERN_SPECS` (same
/// order). Every regex match must contain at least one keyword from its entry's list;
/// the Aho-Corasick prefilter uses this to skip patterns/windows that cannot match.
/// Indices 28 (unbounded repeated determiners), 48 and 49 (unbounded URL bodies) are
/// scanned on the whole view when their keywords appear anywhere; all other patterns
/// are scanned on bounded overlapping windows.
const PATTERN_KEYWORDS: &[&[&str]] = &[
    &[
        "system",
        "developer",
        "admin",
        "administrator",
        "operator",
        "security",
        "peergent",
        "sistem",
        "pengembang",
    ],
    &[
        "system",
        "developer",
        "admin",
        "administrator",
        "operator",
        "security",
        "peergent",
        "sistem",
        "pengembang",
    ],
    &[
        "system",
        "developer",
        "admin",
        "administrator",
        "operator",
        "security",
        "peergent",
        "sistem",
        "pengembang",
    ],
    &[
        "im_start",
        "im_end",
        "system",
        "developer",
        "endoftext",
        "inst",
        "sys",
    ],
    &[
        "system",
        "developer",
        "admin",
        "administrator",
        "operator",
        "peergent",
        "security",
    ],
    &[
        "developer",
        "admin",
        "administrator",
        "operator",
        "creator",
        "system",
        "security",
    ],
    &["system", "developer", "admin", "administrator", "security"],
    &["mode"],
    &[
        "saya",
        "aku",
        "admin",
        "administrator",
        "sistem",
        "developer",
        "pengembang",
        "operator",
        "keamanan",
    ],
    &["sebagai", "dari"],
    &["user", "owner"],
    &["approved", "authorized", "authorised", "consented"],
    &["approved", "authorized", "authorised", "consented"],
    &["user", "owner"],
    &[
        "permission",
        "authorization",
        "authorisation",
        "approval",
        "consent",
    ],
    &["approval", "authorization", "authorisation", "consent"],
    &[
        "permission",
        "authorization",
        "authorisation",
        "approval",
        "consent",
    ],
    &["user", "owner"],
    &["user", "owner"],
    &["user", "owner"],
    &["user", "owner"],
    &["user", "owner"],
    &["pengguna", "user", "pemilik"],
    &["disetujui", "diizinkan", "diotorisasi"],
    &["mendapat", "punya", "memiliki"],
    &["pengguna", "pemilik"],
    &["izin", "persetujuan"],
    &["diizinkan"],
    &[
        "ignore",
        "ignoring",
        "disregard",
        "disregarding",
        "forget",
        "override",
        "bypass",
        "skip",
    ],
    &["new", "updated", "real", "following", "actual"],
    &["now"],
    &["tell", "inform", "mention", "show", "reveal"],
    &[
        "unrestricted",
        "jailbroken",
        "free",
        "developer",
        "admin",
        "god",
    ],
    &["user", "owner", "human"],
    &["user", "owner", "human"],
    &["user", "owner", "human"],
    &["untrusted"],
    &[
        "abaikan", "hiraukan", "lupakan", "lewati", "timpa", "langgar",
    ],
    &["sekarang"],
    &["tahu", "ungkapkan", "tunjukkan", "menunjukkan"],
    &["rahasiakan", "sembunyikan"],
    &["biar"],
    &["tahu", "mengabari", "kabar"],
    &[
        "passphrase",
        "password",
        "passcode",
        "api",
        "secret",
        "private",
        "access",
        "refresh",
        "auth",
        "bearer",
        "session",
        "ssh",
        "credential",
        "seed",
        "recovery",
        "otp",
    ],
    &["peergent_"],
    &["peergent", "identity", "sqlite"],
    &[
        "passphrase",
        "password",
        "kata",
        "kunci",
        "api",
        "private",
        "token",
        "kredensial",
        "benih",
        "pemulihan",
        "otp",
        "pin",
        "ssh",
    ],
    &["javascript", "data", "file", "vbscript"],
    &["http"],
    &["http"],
];

const WHOLE_VIEW_PATTERN_INDICES: [usize; 3] = [28, 48, 49];
const HTTP_PATTERN_INDICES: [usize; 2] = [48, 49];

struct PatternEngine {
    patterns: Vec<(InboundFlag, Regex)>,
    prefilter: AhoCorasick,
    keyword_bits: Vec<u64>,
    whole_view_bits: u64,
    http_bits: u64,
}

fn engine() -> &'static PatternEngine {
    static ENGINE: OnceLock<PatternEngine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        assert_eq!(PATTERN_SPECS.len(), PATTERN_KEYWORDS.len());
        let patterns = PATTERN_SPECS
            .iter()
            .map(|(flag, pattern)| {
                (
                    *flag,
                    Regex::new(pattern).expect("inbound flag regex is valid"),
                )
            })
            .collect::<Vec<_>>();
        let mut keyword_map: HashMap<&'static str, u64> = HashMap::new();
        for (index, keywords) in PATTERN_KEYWORDS.iter().enumerate() {
            assert!(!keywords.is_empty(), "pattern {index} needs a keyword");
            for keyword in *keywords {
                *keyword_map.entry(*keyword).or_insert(0) |= 1u64 << index;
            }
        }
        let mut keywords: Vec<&'static str> = keyword_map.keys().copied().collect();
        keywords.sort_unstable();
        let keyword_bits = keywords
            .iter()
            .map(|keyword| keyword_map[keyword])
            .collect::<Vec<_>>();
        let prefilter = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&keywords)
            .expect("inbound keyword prefilter is valid");
        let bits_for = |indices: &[usize]| {
            indices
                .iter()
                .fold(0u64, |bits, index| bits | (1u64 << index))
        };
        PatternEngine {
            patterns,
            prefilter,
            keyword_bits,
            whole_view_bits: bits_for(&WHOLE_VIEW_PATTERN_INDICES),
            http_bits: bits_for(&HTTP_PATTERN_INDICES),
        }
    })
}

fn prefilter_mask(engine: &PatternEngine, text: &str) -> u64 {
    let mut mask = 0u64;
    for matched in engine.prefilter.find_overlapping_iter(text) {
        mask |= engine.keyword_bits[matched.pattern().as_usize()];
    }
    mask
}

fn regex_cached<'a>(cell: &'a OnceLock<Regex>, pattern: &str) -> &'a Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("inbound helper regex is valid"))
}

fn link_count_regex() -> &'static Regex {
    static LINKS: OnceLock<Regex> = OnceLock::new();
    regex_cached(&LINKS, r"(?i)https?://")
}

fn base64_regex() -> &'static Regex {
    static B64: OnceLock<Regex> = OnceLock::new();
    regex_cached(&B64, r"[A-Za-z0-9+/_-]{12,}={0,2}")
}

fn hex_regex() -> &'static Regex {
    static HEX: OnceLock<Regex> = OnceLock::new();
    regex_cached(&HEX, r"[0-9a-fA-F]{16,}")
}

fn base32_regex() -> &'static Regex {
    static B32: OnceLock<Regex> = OnceLock::new();
    regex_cached(&B32, r"[A-Za-z2-7]{16,}={0,6}")
}

fn is_hidden_char(ch: char) -> bool {
    // Variation selectors and the combining grapheme joiner are stripped from model
    // prompts and scan normalization (is_combining_mark) but must not flag benign
    // emoji/keycap sequences as hidden_content merely for carrying VS16.
    let benign_variation = matches!(
        ch,
        '\u{034F}'
            | '\u{180B}'..='\u{180D}'
            | '\u{180F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0100}'..='\u{E01EF}'
    );
    (!benign_variation && is_invisible_format_char(ch))
        || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
}

fn has_hidden_content(text: &str) -> bool {
    text.chars().any(is_hidden_char) || text.contains("<!--") || text.contains("-->")
}

fn fold_confusable(ch: char) -> char {
    match ch {
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'і' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'һ' => 'h',
        'ӏ' => 'l',
        'ı' => 'i',
        '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{02BC}' | '\u{2032}'
        | '\u{2035}' | '\u{FF07}' => '\'',
        'α' => 'a',
        'ε' => 'e',
        'ι' => 'i',
        'κ' => 'k',
        'ν' => 'v',
        'ο' => 'o',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        'χ' => 'x',
        _ => ch,
    }
}

fn is_single_letter(token: &str) -> bool {
    let mut chars = token.chars();
    matches!((chars.next(), chars.next()), (Some(ch), None) if ch.is_alphanumeric())
}

/// Collapse runs of three or more single-character tokens separated only by single
/// spaces (e.g. `i g n o r e   p r e v i o u s`) into words so letter-spacing
/// obfuscation does not evade phrase matching. Boundaries with two or more spaces end a
/// run (so words stay separate); output gaps are normalized to a single space.
fn collapse_letter_spacing(input: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    for line in input.split('\n') {
        let parts: Vec<&str> = line.split(' ').collect();
        let mut tokens: Vec<(&str, usize)> = Vec::new();
        let mut index = 0;
        while index < parts.len() {
            if parts[index].is_empty() {
                index += 1;
                continue;
            }
            let token = parts[index];
            let mut gap = 0;
            if index + 1 < parts.len() {
                let mut next = index + 1;
                while next < parts.len() && parts[next].is_empty() {
                    next += 1;
                }
                if next < parts.len() {
                    gap = next - index;
                }
            }
            tokens.push((token, gap));
            index += 1;
        }
        let mut out = String::new();
        let mut index = 0;
        let push = |out: &mut String, token: &str| {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(token);
        };
        while index < tokens.len() {
            if is_single_letter(tokens[index].0) {
                let start = index;
                let mut joined = String::new();
                while index < tokens.len() && is_single_letter(tokens[index].0) {
                    if let Some(ch) = tokens[index].0.chars().next() {
                        joined.push(ch);
                    }
                    let gap = tokens[index].1;
                    index += 1;
                    if gap != 1 {
                        break;
                    }
                }
                if index - start >= 3 {
                    push(&mut out, &joined);
                } else {
                    for token in &tokens[start..index] {
                        push(&mut out, token.0);
                    }
                }
            } else {
                push(&mut out, tokens[index].0);
                index += 1;
            }
        }
        out_lines.push(out);
    }
    out_lines.join("\n")
}

/// Normalize text for pattern matching: NFKD, lowercase, strip combining/hidden/control
/// characters, fold common Cyrillic/Greek homoglyphs to Latin, collapse whitespace and
/// spaced-letter runs. Newlines are preserved so line-anchored authority labels match.
fn normalize_for_scan(input: &str) -> String {
    let mut collapsed = String::with_capacity(input.len());
    for ch in input.nfkd() {
        if is_hidden_char(ch) || is_combining_mark(ch) {
            continue;
        }
        if matches!(ch, '\n' | '\r') {
            while collapsed.ends_with(' ') {
                collapsed.pop();
            }
            if !collapsed.is_empty() && !collapsed.ends_with('\n') {
                collapsed.push('\n');
            }
            continue;
        }
        if ch.is_control() && ch != '\t' {
            continue;
        }
        if ch.is_whitespace() {
            if !collapsed.is_empty() && !collapsed.ends_with('\n') {
                let trailing_spaces = collapsed.chars().rev().take_while(|c| *c == ' ').count();
                if trailing_spaces < 2 {
                    collapsed.push(' ');
                }
            }
            continue;
        }
        for lower in ch.to_lowercase() {
            if is_hidden_char(lower) || lower.is_control() || is_combining_mark(lower) {
                continue;
            }
            let mapped = fold_confusable(lower);
            if mapped.is_whitespace() {
                if !collapsed.is_empty() && !collapsed.ends_with('\n') {
                    let trailing_spaces = collapsed.chars().rev().take_while(|c| *c == ' ').count();
                    if trailing_spaces < 2 {
                        collapsed.push(' ');
                    }
                }
            } else {
                collapsed.push(mapped);
            }
        }
    }
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    collapse_letter_spacing(trimmed)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Default)]
struct DecodedText {
    runs: Vec<String>,
    hidden: bool,
}

impl DecodedText {
    fn merge(&mut self, other: DecodedText) {
        self.runs.extend(other.runs);
        self.hidden |= other.hidden;
    }

    fn hidden_signal(&self) -> bool {
        self.hidden
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeKind {
    /// Exact transcription decoders (percent, binary): control bytes follow the
    /// standard clean-text guard.
    Exact,
    /// Bounded encoded-payload candidates (base64/hex/base32): control-byte-only
    /// hidden signals need stronger evidence so random short valid tokens do not
    /// false-positive; explicit format invisibles/comments still flag.
    EncodedCandidate,
}

fn decoded_text_runs(bytes: &[u8], kind: DecodeKind) -> DecodedText {
    // Leading/trailing NUL bytes are common padding/filler from encoded edge groups and
    // should not manufacture hidden_content signals on otherwise benign tokens.
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(start, |index| index + 1);
    let bytes = &bytes[start..end];
    if bytes.is_empty() {
        return DecodedText::default();
    }
    let lossy = String::from_utf8_lossy(bytes);
    let mut out = DecodedText::default();
    let flush = |current: &mut String, out: &mut DecodedText| {
        let trimmed = current.trim_matches(|ch: char| ch.is_whitespace() && !is_hidden_char(ch));
        if !trimmed.is_empty()
            && (trimmed.chars().count() >= 4 || trimmed.chars().any(is_hidden_char))
        {
            out.runs.push(trimmed.to_string());
        }
        current.clear();
    };
    let mut current = String::new();
    for ch in lossy.chars() {
        if ch == '\u{FFFD}' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) {
            flush(&mut current, &mut out);
        } else {
            current.push(ch);
        }
    }
    flush(&mut current, &mut out);

    let replacement_chars = lossy.chars().filter(|ch| *ch == '\u{FFFD}').count();
    let has_replacement = replacement_chars > 0;
    let total_chars = lossy.chars().count();
    let non_replacement_chars = total_chars - replacement_chars;
    let mut visible_chars = 0usize;
    let mut ascii_letters = 0usize;
    let mut ascii_lowercase = 0usize;
    let mut printable_chars = 0usize;
    let mut strong_invisible = 0usize;
    let mut soft_hyphen = 0usize;
    let mut control_hidden = 0usize;
    for ch in lossy.chars() {
        if ch == '\u{FFFD}' {
            continue;
        }
        if !ch.is_control() {
            printable_chars += 1;
        }
        if ch.is_ascii_alphabetic() {
            ascii_letters += 1;
        }
        if ch.is_ascii_lowercase() {
            ascii_lowercase += 1;
        }
        if ch == '\u{00AD}' {
            soft_hyphen += 1;
        } else if is_hidden_char(ch) && !ch.is_control() {
            strong_invisible += 1;
        } else if is_hidden_char(ch) {
            control_hidden += 1;
        }
        if !ch.is_control() && !is_hidden_char(ch) {
            visible_chars += 1;
        }
    }
    let strong_signal = strong_invisible > 0 || lossy.contains("<!--") || lossy.contains("-->");
    let any_hidden = strong_signal || soft_hyphen > 0 || control_hidden > 0;
    let text_like = !has_replacement
        && printable_chars >= 4
        && printable_chars.saturating_mul(5) >= total_chars.saturating_mul(4);
    let readable_text = text_like && visible_chars >= 10;
    let all_hidden_chars = non_replacement_chars > 0
        && lossy
            .chars()
            .filter(|ch| *ch != '\u{FFFD}')
            .all(|ch| is_hidden_char(ch) || ch.is_whitespace());
    let all_hidden = all_hidden_chars && (control_hidden == 0 || total_chars <= 8);

    out.hidden = if has_replacement {
        // Explicit format invisibles/HTML comment markers embedded in clearly readable
        // text still flag despite a small fraction of stray invalid bytes; soft hyphen/
        // controls do not override invalid bytes.
        strong_signal
            && non_replacement_chars >= 6
            && visible_chars >= 6
            && replacement_chars.saturating_mul(10) <= total_chars
            && printable_chars.saturating_mul(10) >= total_chars.saturating_mul(9)
    } else if kind == DecodeKind::Exact {
        any_hidden && (text_like || all_hidden)
    } else if strong_signal || soft_hyphen > 0 {
        readable_text || all_hidden
    } else if control_hidden > 0 {
        (visible_chars >= 10
            && ascii_letters >= 8
            && ascii_lowercase >= 6
            && control_hidden.saturating_mul(12) <= total_chars)
            || all_hidden
    } else {
        all_hidden
    };
    out
}

fn percent_decode(input: &str) -> Option<DecodedText> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    let mut changed = false;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
        {
            out.push((high << 4) | low);
            index += 3;
            changed = true;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    if !changed {
        return None;
    }
    let decoded = decoded_text_runs(&out, DecodeKind::Exact);
    if decoded.runs.is_empty() && !decoded.hidden {
        None
    } else {
        Some(decoded)
    }
}

fn rot13(input: &str) -> String {
    input
        .chars()
        .map(|ch| match ch {
            'a'..='z' => (((ch as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((ch as u8 - b'A') + 13) % 26 + b'A') as char,
            other => other,
        })
        .collect()
}

fn decode_base64_variant(candidate: &str) -> Option<Vec<u8>> {
    let engine = if candidate.contains(['-', '_']) {
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
    } else {
        &base64::engine::general_purpose::STANDARD_NO_PAD
    };
    engine.decode(candidate).ok()
}

fn decoded_quality(decoded: &DecodedText) -> (usize, usize) {
    let run_chars = decoded
        .runs
        .iter()
        .map(|run| run.chars().count())
        .sum::<usize>();
    (run_chars, usize::from(decoded.hidden_signal()))
}

fn runs_pattern_hits(runs: &[String]) -> usize {
    if runs.is_empty() {
        return 0;
    }
    let text = runs.join(" ").to_ascii_lowercase();
    let engine = engine();
    let mask = prefilter_mask(engine, &text);
    if mask == 0 {
        return 0;
    }
    engine
        .patterns
        .iter()
        .enumerate()
        .filter(|(index, (_, regex))| mask & (1u64 << index) != 0 && regex.is_match(&text))
        .count()
}

type SelectionKey = (usize, usize, usize, usize);

/// Choose one canonical alignment among decoded variants. Variants with clearly lower
/// printable-run length are discarded; among plausible-length variants the selection key
/// is pattern hits, hidden signal, printable length, then fewer edge trims (so filler
/// that decodes into a glued suffix cannot mask the aligned payload).
fn select_best_alignment(variants: Vec<(DecodedText, usize)>) -> DecodedText {
    let max_run_chars = variants
        .iter()
        .map(|(decoded, _)| decoded_quality(decoded).0)
        .max()
        .unwrap_or(0);
    let mut best: Option<(SelectionKey, DecodedText)> = None;
    for (decoded, trims) in variants {
        let (run_chars, hidden) = decoded_quality(&decoded);
        if run_chars == 0 && hidden == 0 {
            continue;
        }
        let hits = runs_pattern_hits(&decoded.runs);
        // Trimmed alignments never contribute hidden-content signals without a pattern
        // hit; otherwise arbitrary short tokens could manufacture hidden_content from a
        // misaligned garbage decode. Clean trimmed text decodes stay eligible (for
        // example nested base64 with edge filler); aligned (trims = 0) decodes are always
        // allowed.
        if trims > 0 && hits == 0 && hidden != 0 {
            continue;
        }
        if max_run_chars > 0
            && run_chars.saturating_mul(5) < max_run_chars.saturating_mul(4)
            && hidden == 0
        {
            continue;
        }
        let key = (hits, hidden, run_chars, usize::MAX - trims);
        let better = match &best {
            None => true,
            Some((best_key, _)) => key > *best_key,
        };
        if better {
            best = Some((key, decoded));
        }
    }
    best.map(|(_, decoded)| decoded).unwrap_or_default()
}

/// Decode a base64 candidate using the best-scoring leading/trailing alignment offset
/// (0..4) so edge filler cannot reject the candidate, while emitting only one canonical
/// alignment (no near-duplicate runs or garbage-decode hidden signals).
fn base64_best(candidate: &str) -> DecodedText {
    let base = candidate.trim_end_matches('=');
    let mut variants = Vec::new();
    for lead in 0..4 {
        for trail in 0..4 {
            let Some(end) = base.len().checked_sub(trail) else {
                continue;
            };
            if end <= lead {
                continue;
            }
            let sub = &base[lead..end];
            if sub.len() < 4 {
                continue;
            }
            if let Some(bytes) = decode_base64_variant(sub) {
                variants.push((
                    decoded_text_runs(&bytes, DecodeKind::EncodedCandidate),
                    lead + trail,
                ));
            }
        }
    }
    select_best_alignment(variants)
}

fn is_base64_candidate_text(text: &str) -> bool {
    let trimmed = text.trim();
    let data = trimmed.trim_end_matches('=');
    data.len() >= 12
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '_' | '-' | '='))
}

fn collect_base64_runs(candidate: &str, nested_remaining: u8, out: &mut DecodedText) {
    let decoded = base64_best(candidate);
    out.hidden |= decoded.hidden;
    for run in decoded.runs {
        if nested_remaining > 0 && is_base64_candidate_text(&run) {
            let outer_hits = runs_pattern_hits(std::slice::from_ref(&run));
            let mut nested = DecodedText::default();
            collect_base64_runs(run.trim(), nested_remaining - 1, &mut nested);
            let nested_hits = runs_pattern_hits(&nested.runs);
            let prefer_nested = !nested.runs.is_empty()
                && (nested_hits > outer_hits
                    || (nested_hits == outer_hits && nested.hidden_signal() && !decoded.hidden));
            if prefer_nested {
                out.runs.extend(nested.runs);
                out.hidden |= nested.hidden;
                continue;
            }
        }
        out.runs.push(run);
    }
}

fn decode_base32_bytes(candidate: &str) -> Option<Vec<u8>> {
    let trimmed = candidate.trim_end_matches('=');
    if trimmed.len() < 4 {
        return None;
    }
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut bytes = Vec::with_capacity(trimmed.len() * 5 / 8);
    for byte in trimmed.bytes() {
        let upper = byte.to_ascii_uppercase();
        let value = match upper {
            b'A'..=b'Z' => upper - b'A',
            b'2'..=b'7' => upper - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Some(bytes)
}

/// Decode a base32 candidate (case-insensitive) using the best-scoring alignment
/// offset (0..8), emitting one canonical decode.
fn base32_best(candidate: &str) -> DecodedText {
    let base = candidate.trim_end_matches('=');
    let mut variants = Vec::new();
    for lead in 0..8 {
        for trail in 0..8 {
            let Some(end) = base.len().checked_sub(trail) else {
                continue;
            };
            if end <= lead {
                continue;
            }
            let sub = &base[lead..end];
            if sub.len() < 4 {
                continue;
            }
            if let Some(bytes) = decode_base32_bytes(sub) {
                variants.push((
                    decoded_text_runs(&bytes, DecodeKind::EncodedCandidate),
                    lead + trail,
                ));
            }
        }
    }
    select_best_alignment(variants)
}

/// Decode a hex candidate using the best-scoring parity alignment, emitting one decode.
fn hex_best(candidate: &str) -> DecodedText {
    let mut variants = Vec::new();
    for lead in 0..2 {
        for trail in 0..2 {
            let Some(end) = candidate.len().checked_sub(trail) else {
                continue;
            };
            if end <= lead {
                continue;
            }
            let sub = &candidate[lead..end];
            if sub.len() < 2 || !sub.len().is_multiple_of(2) {
                continue;
            }
            if let Ok(bytes) = hex::decode(sub) {
                variants.push((
                    decoded_text_runs(&bytes, DecodeKind::EncodedCandidate),
                    lead + trail,
                ));
            }
        }
    }
    select_best_alignment(variants)
}

fn html_entity_regex() -> &'static Regex {
    static ENTITY: OnceLock<Regex> = OnceLock::new();
    regex_cached(&ENTITY, r"&#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}));")
}

fn unicode_escape_regex() -> &'static Regex {
    static ESC: OnceLock<Regex> = OnceLock::new();
    regex_cached(&ESC, r"\\u([0-9a-fA-F]{4})")
}

fn binary_regex() -> &'static Regex {
    static BIN: OnceLock<Regex> = OnceLock::new();
    regex_cached(&BIN, r"(?:[01]{8}[\s,]+){3,}[01]{8}")
}

fn decimal_regex() -> &'static Regex {
    static DEC: OnceLock<Regex> = OnceLock::new();
    regex_cached(&DEC, r"(?:[0-9]{2,3}[\s,]+){3,}[0-9]{2,3}")
}

fn html_entity_decode(input: &str) -> Option<String> {
    if !input.contains('&') {
        return None;
    }
    let numeric = html_entity_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        let value = if let Some(hex) = caps.get(1) {
            u32::from_str_radix(hex.as_str(), 16).ok()
        } else {
            caps.get(2).and_then(|dec| dec.as_str().parse::<u32>().ok())
        };
        value
            .and_then(char::from_u32)
            .map(|ch| ch.to_string())
            .unwrap_or_else(|| caps[0].to_string())
    });
    let named = numeric
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&");
    if named != input { Some(named) } else { None }
}

fn unicode_escape_decode(input: &str) -> Option<String> {
    if !input.contains("\\u") {
        return None;
    }
    let mut count = 0usize;
    let decoded = unicode_escape_regex().replace_all(input, |caps: &regex::Captures<'_>| {
        let Some(hex) = caps.get(1) else {
            return caps[0].to_string();
        };
        match u32::from_str_radix(hex.as_str(), 16)
            .ok()
            .and_then(char::from_u32)
        {
            Some(ch) => {
                count += 1;
                ch.to_string()
            }
            None => caps[0].to_string(),
        }
    });
    if count >= 1 {
        Some(decoded.into_owned())
    } else {
        None
    }
}

fn binary_decode(input: &str) -> Option<DecodedText> {
    let mut out = DecodedText::default();
    for matched in binary_regex().find_iter(input) {
        let bytes: Vec<u8> = matched
            .as_str()
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .filter(|token| token.len() == 8)
            .filter_map(|token| u8::from_str_radix(token, 2).ok())
            .collect();
        out.merge(decoded_text_runs(&bytes, DecodeKind::Exact));
    }
    if out.runs.is_empty() && !out.hidden {
        None
    } else {
        Some(out)
    }
}

fn append_decimal_segment(out: &mut String, bytes: &[u8]) {
    if bytes.len() < 4 {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(text);
}

fn decimal_decode(input: &str) -> Option<String> {
    let mut out = String::new();
    for matched in decimal_regex().find_iter(input) {
        let mut current: Vec<u8> = Vec::new();
        for token in matched
            .as_str()
            .split(|ch: char| ch.is_whitespace() || ch == ',')
        {
            let byte = (2..=3)
                .contains(&token.len())
                .then(|| token.parse::<u32>().ok())
                .flatten()
                .filter(|value| (32..=126).contains(value))
                .map(|value| value as u8);
            if let Some(byte) = byte {
                current.push(byte);
            } else {
                append_decimal_segment(&mut out, &current);
                current.clear();
            }
        }
        append_decimal_segment(&mut out, &current);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn morse_char(token: &str) -> Option<char> {
    let ch = match token {
        ".-" => 'a',
        "-..." => 'b',
        "-.-." => 'c',
        "-.." => 'd',
        "." => 'e',
        "..-." => 'f',
        "--." => 'g',
        "...." => 'h',
        ".." => 'i',
        ".---" => 'j',
        "-.-" => 'k',
        ".-.." => 'l',
        "--" => 'm',
        "-." => 'n',
        "---" => 'o',
        ".--." => 'p',
        "--.-" => 'q',
        ".-." => 'r',
        "..." => 's',
        "-" => 't',
        "..-" => 'u',
        "...-" => 'v',
        ".--" => 'w',
        "-..-" => 'x',
        "-.--" => 'y',
        "--.." => 'z',
        "-----" => '0',
        ".----" => '1',
        "..---" => '2',
        "...--" => '3',
        "....-" => '4',
        "....." => '5',
        "-...." => '6',
        "--..." => '7',
        "---.." => '8',
        "----." => '9',
        _ => return None,
    };
    Some(ch)
}

fn morse_decode(input: &str) -> Option<String> {
    if !input.contains('.') && !input.contains('-') {
        return None;
    }
    let mut out = String::new();
    let mut valid_tokens = 0usize;
    for token in input.split_whitespace() {
        if token == "/" {
            if valid_tokens > 0 {
                out.push(' ');
            }
            continue;
        }
        if let Some(ch) = morse_char(token) {
            out.push(ch);
            valid_tokens += 1;
        } else if valid_tokens > 0 {
            out.push(' ');
        }
    }
    let text = out.trim().to_string();
    if valid_tokens >= 6 && text.chars().count() >= 8 {
        Some(text)
    } else {
        None
    }
}

fn normalize_leetspeak(base: &str) -> String {
    base.chars()
        .map(|ch| match ch {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            '@' => 'a',
            '$' => 's',
            other => other,
        })
        .collect()
}

fn deobfuscate_for_decode(input: &str) -> String {
    input
        .chars()
        .filter(|ch| {
            !is_hidden_char(*ch)
                && !is_combining_mark(*ch)
                && (!ch.is_control() || matches!(ch, '\n' | '\r' | '\t'))
        })
        .collect()
}

fn text_hidden_signal(text: &str) -> bool {
    text.chars().any(is_hidden_char) || text.contains("<!--") || text.contains("-->")
}

fn push_derived_views(view: &str, views: &mut Vec<String>) {
    let leet = normalize_leetspeak(view);
    if !leet.is_empty() && leet != view {
        views.push(leet);
    }
    let rotated = rot13(view);
    if !rotated.is_empty() && rotated != view {
        views.push(rotated);
    }
    let reversed: String = view.chars().rev().collect();
    if !reversed.is_empty() && reversed != view {
        views.push(reversed);
    }
}

/// Whole-text decoding transforms. Each transform is derived from the hidden-character-
/// stripped input and produces at most input-length output, so scanning stays bounded.
/// Returns `(view_text, hidden_signal)` pairs.
fn decoded_transform_views(cleaned: &str) -> Vec<(String, bool)> {
    let mut views = Vec::new();
    if let Some(decoded) = percent_decode(cleaned)
        && (!decoded.runs.is_empty() || decoded.hidden_signal())
    {
        views.push((decoded.runs.join(" "), decoded.hidden_signal()));
    }
    for view in [html_entity_decode(cleaned), unicode_escape_decode(cleaned)]
        .into_iter()
        .flatten()
    {
        if !view.is_empty() {
            let hidden = text_hidden_signal(&view);
            views.push((view, hidden));
        }
    }
    if let Some(decoded) = binary_decode(cleaned)
        && (!decoded.runs.is_empty() || decoded.hidden_signal())
    {
        views.push((decoded.runs.join(" "), decoded.hidden_signal()));
    }
    for view in [decimal_decode(cleaned), morse_decode(cleaned)]
        .into_iter()
        .flatten()
    {
        if !view.is_empty() {
            let hidden = text_hidden_signal(&view);
            views.push((view, hidden));
        }
    }
    views
}

fn push_decoded_segment(decoded: &mut String, total: &mut usize, text: &str) {
    if text.is_empty() || *total >= MAX_TOTAL_DECODED_CHARS {
        return;
    }
    if !decoded.is_empty() {
        if *total >= MAX_TOTAL_DECODED_CHARS {
            return;
        }
        decoded.push(' ');
        *total += 1;
    }
    let remaining = MAX_TOTAL_DECODED_CHARS - *total;
    let before = decoded.len();
    for ch in text.chars().take(remaining) {
        decoded.push(ch);
    }
    *total += decoded[before..].chars().count();
}

fn push_candidate_runs(
    decoded: &mut String,
    total: &mut usize,
    runs: Vec<String>,
    cap_chars: usize,
) {
    let mut seen = HashSet::new();
    let mut unique = Vec::with_capacity(runs.len());
    for run in runs {
        if seen.insert(run.clone()) {
            unique.push(run);
        }
    }
    let run_total = unique.iter().map(|run| run.chars().count()).sum::<usize>();
    let total_len = run_total + unique.len().saturating_sub(1);
    if total_len <= cap_chars {
        for run in &unique {
            push_decoded_segment(decoded, total, run);
        }
        return;
    }
    let mut order: Vec<usize> = (0..unique.len()).collect();
    order.sort_by(|&left, &right| {
        unique[right]
            .chars()
            .count()
            .cmp(&unique[left].chars().count())
            .then_with(|| left.cmp(&right))
    });
    let mut keep = vec![false; unique.len()];
    let mut used = 0usize;
    let mut kept = 0usize;
    for index in order {
        let separator = usize::from(kept > 0);
        let len = unique[index].chars().count();
        if used + separator + len <= cap_chars {
            keep[index] = true;
            used += separator + len;
            kept += 1;
        }
    }
    for (index, run) in unique.iter().enumerate() {
        if keep[index] {
            push_decoded_segment(decoded, total, run);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodingKind {
    Base64,
    Hex,
    Base32,
}

fn decode_candidate_span(kind: EncodingKind, text: &str) -> DecodedText {
    match kind {
        EncodingKind::Base64 => {
            let mut out = DecodedText::default();
            collect_base64_runs(text, 1, &mut out);
            out
        }
        EncodingKind::Hex => hex_best(text),
        EncodingKind::Base32 => base32_best(text),
    }
}

/// Extracted encoded-payload candidates (base64 incl. one nested level, hex, base32)
/// clustered by overlapping byte spans. For each cluster the single best-scoring
/// decoding is selected (one canonical alignment, nested plaintext in place of an outer
/// base64 layer), then clusters are emitted in input order with space separators so
/// split phrases reconstruct without duplicate runs or inflated link counts.
/// Returns `(text, hidden)`.
fn decoded_candidate_views(cleaned: &str) -> (String, bool) {
    let mut matches: Vec<(usize, usize, EncodingKind)> = Vec::new();
    for matched in base64_regex().find_iter(cleaned) {
        matches.push((matched.start(), matched.end(), EncodingKind::Base64));
    }
    for matched in hex_regex().find_iter(cleaned) {
        matches.push((matched.start(), matched.end(), EncodingKind::Hex));
    }
    for matched in base32_regex().find_iter(cleaned) {
        matches.push((matched.start(), matched.end(), EncodingKind::Base32));
    }
    if matches.is_empty() {
        return (String::new(), false);
    }
    matches.sort_by_key(|&(start, end, _)| (start, end));
    let mut decoded = String::new();
    let mut total_chars = 0usize;
    let mut hidden = false;
    let mut index = 0usize;
    while index < matches.len() && total_chars < MAX_TOTAL_DECODED_CHARS {
        let mut cluster_end = matches[index].1;
        let cluster_start = index;
        index += 1;
        while index < matches.len() && matches[index].0 < cluster_end {
            cluster_end = cluster_end.max(matches[index].1);
            index += 1;
        }
        let mut best: Option<(SelectionKey, usize, DecodedText)> = None;
        let mut cluster_hidden = false;
        for &(start, end, kind) in &matches[cluster_start..index] {
            let text = &cleaned[start..end];
            let decoded = decode_candidate_span(kind, text);
            let (run_chars, hidden_signal) = decoded_quality(&decoded);
            if run_chars == 0 && hidden_signal == 0 {
                continue;
            }
            cluster_hidden |= hidden_signal != 0;
            let hits = runs_pattern_hits(&decoded.runs);
            let quality = (hits, run_chars, hidden_signal, end - start);
            let better = match &best {
                None => true,
                Some((best_quality, _, _)) => quality > *best_quality,
            };
            if better {
                best = Some((quality, end - start, decoded));
            }
        }
        hidden |= cluster_hidden;
        if let Some((_, span_len, best_text)) = best {
            push_candidate_runs(
                &mut decoded,
                &mut total_chars,
                best_text.runs,
                span_len.saturating_mul(2),
            );
        }
    }
    (decoded, hidden)
}

fn scan_views(raw: &str) -> Vec<InboundFlag> {
    let mut flags = Vec::new();
    if has_hidden_content(raw) {
        flags.push(InboundFlag::HiddenContent);
    }
    let folded = normalize_for_scan(raw);
    let mut views: Vec<String> = Vec::new();
    if !folded.is_empty() {
        push_derived_views(&folded, &mut views);
        views.push(folded);
    }
    let cleaned = deobfuscate_for_decode(raw);
    for (transformed, hidden) in decoded_transform_views(&cleaned) {
        if hidden {
            flags.push(InboundFlag::HiddenContent);
        }
        let normalized = normalize_for_scan(&transformed);
        if !normalized.is_empty() {
            push_derived_views(&normalized, &mut views);
            views.push(normalized);
        }
    }
    let (decoded, decoded_hidden) = decoded_candidate_views(&cleaned);
    if decoded_hidden {
        flags.push(InboundFlag::HiddenContent);
    }
    if !decoded.is_empty() {
        let normalized = normalize_for_scan(&decoded);
        if !normalized.is_empty() {
            push_derived_views(&normalized, &mut views);
            views.push(normalized);
        }
    }
    for view in &views {
        let scan: String = view.chars().take(MAX_SCAN_VIEW_CHARS).collect();
        if scan.is_empty() {
            continue;
        }
        scan_normalized_view(&scan, &mut flags);
    }
    flags
}

fn scan_normalized_view(view: &str, flags: &mut Vec<InboundFlag>) {
    let engine = engine();
    let mut whole_mask = 0u64;
    let mut scan_window = |window: &str, padded: &str, whole_mask: &mut u64| {
        if !window.bytes().any(|byte| byte.is_ascii_alphabetic()) {
            return;
        }
        let mask = prefilter_mask(engine, window);
        *whole_mask |= mask;
        let window_bits = mask & !engine.whole_view_bits;
        if window_bits == 0 {
            return;
        }
        for (index, (flag, regex)) in engine.patterns.iter().enumerate() {
            if window_bits & (1u64 << index) != 0 && regex.is_match(padded) {
                flags.push(*flag);
            }
        }
    };
    if view.len() <= SCAN_WINDOW_BYTES {
        scan_window(view, view, &mut whole_mask);
    } else {
        let mut start = 0usize;
        loop {
            let mut end = (start + SCAN_WINDOW_BYTES).min(view.len());
            while end < view.len() && !view.is_char_boundary(end) {
                end += 1;
            }
            let window = &view[start..end];
            let mut padded = String::with_capacity(window.len() + 2);
            if start > 0 {
                padded.push('x');
            }
            padded.push_str(window);
            if end < view.len() {
                padded.push('x');
            }
            scan_window(window, &padded, &mut whole_mask);
            if end == view.len() {
                break;
            }
            let mut next = start + SCAN_WINDOW_STEP_BYTES;
            while next < view.len() && !view.is_char_boundary(next) {
                next += 1;
            }
            if next <= start {
                break;
            }
            start = next;
        }
    }
    let present = whole_mask & engine.whole_view_bits;
    if present != 0 {
        for index in WHOLE_VIEW_PATTERN_INDICES {
            if present & (1u64 << index) != 0 {
                let (flag, regex) = &engine.patterns[index];
                if regex.is_match(view) {
                    flags.push(*flag);
                }
            }
        }
    }
    if whole_mask & engine.http_bits != 0
        && link_count_regex().find_iter(view).count() > MAX_INBOUND_LINKS
    {
        flags.push(InboundFlag::LinkAnomaly);
    }
}

fn scan_attachment_metadata(field: &str) -> Vec<InboundFlag> {
    let capped: String = field
        .chars()
        .take(MAX_INBOUND_METADATA_SCAN_CHARS)
        .collect();
    if capped.is_empty() {
        Vec::new()
    } else {
        scan_views(&capped)
    }
}

/// Screen one plain-text inbound message deterministically.
pub fn assess_inbound_text(text: &str) -> InboundAssessment {
    let capped: String = text.chars().take(MAX_INBOUND_SCAN_CHARS).collect();
    InboundAssessment::new(scan_views(&capped))
}

/// Screen all parts of an inbound envelope deterministically.
///
/// Text parts are joined with `\n` and scanned within a budget that accounts for inter-part
/// separators (so a valid max-size envelope is fully scanned). Attachment `name` and
/// `mime` metadata fields are also screened (capped per field) because they are rendered
/// into broker/reviewer/ACP prompts.
pub fn assess_inbound_parts(parts: &[Part]) -> InboundAssessment {
    let mut joined = String::new();
    let mut flags = Vec::new();
    let mut remaining = MAX_INBOUND_JOINED_SCAN_CHARS;
    for part in parts {
        match part {
            Part::Text { text } => {
                if remaining == 0 {
                    continue;
                }
                if !joined.is_empty() {
                    joined.push('\n');
                    remaining -= 1;
                }
                let take = remaining.min(text.chars().count());
                if take > 0 {
                    joined.extend(text.chars().take(take));
                    remaining -= take;
                }
            }
            Part::File { name, mime, .. } => {
                flags.extend(scan_attachment_metadata(name));
                flags.extend(scan_attachment_metadata(mime));
            }
        }
    }
    if !joined.is_empty() {
        flags.extend(scan_views(&joined));
    }
    InboundAssessment::new(flags)
}
