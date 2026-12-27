use sha2::{Digest, Sha256};

/// 64 simple, pronounceable words used to build SAS word pairs.
pub const WORDLIST: [&str; 64] = [
    "acorn", "amber", "anchor", "apple", "april", "arrow", "atlas", "baker", "beacon", "berry",
    "birch", "bloom", "breeze", "brook", "cabin", "candle", "cedar", "clover", "coral", "cotton",
    "creek", "daisy", "dawn", "delta", "ember", "fable", "fern", "field", "finch", "flame",
    "flint", "forest", "frost", "garden", "glade", "grain", "harbor", "hazel", "honey", "island",
    "ivory", "jade", "jasper", "juniper", "kite", "lagoon", "lantern", "leaf", "linden", "maple",
    "meadow", "mellow", "mint", "moss", "nectar", "oak", "ocean", "olive", "opal", "orchard",
    "pebble", "petal", "pine", "plum",
];

/// Short Authentication String: 6 digits + 2 words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sas {
    pub digits: String,
    pub words: Vec<String>,
}

impl Sas {
    /// Human-readable representation, e.g. `042 917 · maple · harbor`.
    pub fn display(&self) -> String {
        let (a, b) = self.digits.split_at(3);
        format!("{a} {} · {}", b, self.words.join(" · "))
    }
}

/// Derive the SAS shown to both humans after the Noise handshake.
///
/// Deterministic from the handshake hash; reveals no key material.
pub fn derive_sas(handshake_hash: &[u8; 32]) -> Sas {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/sas/v1\0");
    hasher.update(handshake_hash);
    let digest = hasher.finalize();

    let number = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    let digits = format!("{number:06}");
    let words = vec![
        WORDLIST[usize::from(digest[4]) & 63].to_string(),
        WORDLIST[usize::from(digest[5]) & 63].to_string(),
    ];
    Sas { digits, words }
}
