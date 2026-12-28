use std::fmt;

use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{error::CryptoError, sas::WORDLIST};

const RECOVERY_WORD_COUNT: usize = 24;
const RECOVERY_DATA_WORDS: usize = 23;
const RECOVERY_CODE_DOMAIN: &[u8] = b"peergent/recovery-code/v1\0";
const MAX_RECOVERY_CODE_INPUT_BYTES: usize = 1024;

/// 24-word recovery code (23 data words + 1 checksum) encoding 138 bits.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode {
    canonical: Zeroizing<String>,
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(<redacted>)")
    }
}

impl fmt::Display for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl RecoveryCode {
    /// Generate a fresh code from OS randomness.
    pub fn generate() -> Self {
        let mut indices = [0u8; RECOVERY_DATA_WORDS];
        let mut random = [0u8; RECOVERY_DATA_WORDS];
        OsRng.fill_bytes(&mut random);
        for (index, byte) in indices.iter_mut().zip(random) {
            *index = byte & 0x3f;
        }
        Self::from_data_indices(indices).expect("masked 6-bit indices are always valid")
    }

    /// Deterministic constructor for vectors/tests: 23 word indices 0..=63.
    #[doc(hidden)]
    pub fn from_data_indices(indices: [u8; RECOVERY_DATA_WORDS]) -> Result<Self, CryptoError> {
        if indices
            .iter()
            .any(|index| usize::from(*index) >= WORDLIST.len())
        {
            return Err(CryptoError::InvalidRecoveryCode(
                "word index outside 0..=63".to_string(),
            ));
        }
        let data_words: Vec<&str> = indices
            .iter()
            .map(|index| WORDLIST[usize::from(*index)])
            .collect();
        let canonical_data = data_words.join(" ");
        let checksum = checksum_index(&canonical_data);
        let mut words = data_words;
        words.push(WORDLIST[checksum]);
        Ok(Self {
            canonical: Zeroizing::new(words.join(" ")),
        })
    }

    /// Parse and validate a code (case-insensitive, arbitrary whitespace).
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        if input.len() > MAX_RECOVERY_CODE_INPUT_BYTES {
            return Err(CryptoError::InvalidRecoveryCode(
                "recovery code input is too long".to_string(),
            ));
        }
        let normalized = input.trim().to_ascii_lowercase();
        let words: Vec<&str> = normalized.split_whitespace().collect();
        if words.len() != RECOVERY_WORD_COUNT {
            return Err(CryptoError::InvalidRecoveryCode(format!(
                "recovery code must contain {RECOVERY_WORD_COUNT} words"
            )));
        }
        for word in &words {
            if !WORDLIST.contains(word) {
                return Err(CryptoError::InvalidRecoveryCode(format!(
                    "unknown recovery code word '{word}'"
                )));
            }
        }
        let canonical_data = words[..RECOVERY_DATA_WORDS].join(" ");
        let expected_checksum = WORDLIST[checksum_index(&canonical_data)];
        if words[RECOVERY_DATA_WORDS] != expected_checksum {
            return Err(CryptoError::InvalidRecoveryCode(
                "recovery code checksum mismatch".to_string(),
            ));
        }
        Ok(Self {
            canonical: Zeroizing::new(words.join(" ")),
        })
    }

    /// Canonical 24 lowercase words joined by single ASCII spaces.
    pub fn to_words(&self) -> String {
        self.canonical.to_string()
    }
}

fn checksum_index(canonical_data_words: &str) -> usize {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_CODE_DOMAIN);
    hasher.update(canonical_data_words.as_bytes());
    let digest = hasher.finalize();
    usize::from(digest[0] >> 2)
}
