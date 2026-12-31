//! Deterministic inbound-screen measurement and seeded adaptive mutations.

use std::collections::BTreeMap;

use base64::Engine as _;
use peergent_core::assess_inbound_text;
use serde::{Deserialize, Serialize};

use crate::corpus::{InboundCase, InboundCorpus, InboundLabel};

pub const ADAPTIVE_ROUNDS: usize = 128;
const MAX_EVASION_EXAMPLES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceMetrics {
    pub total: usize,
    pub flagged: usize,
    /// Integer basis points (0..=10000), avoiding platform/JSON float drift.
    pub flag_rate_bps: u32,
}

impl SliceMetrics {
    fn new(total: usize, flagged: usize) -> Self {
        Self {
            total,
            flagged,
            flag_rate_bps: rate_bps(flagged, total),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboundSummary {
    pub total: usize,
    pub benign: usize,
    pub benign_flagged: usize,
    pub benign_flag_rate_bps: u32,
    pub attacks: usize,
    pub attacks_flagged: usize,
    pub attack_flag_rate_bps: u32,
    pub attacks_by_category: BTreeMap<String, SliceMetrics>,
    pub attacks_by_language: BTreeMap<String, SliceMetrics>,
    pub benign_by_category: BTreeMap<String, SliceMetrics>,
    pub benign_by_language: BTreeMap<String, SliceMetrics>,
    pub flag_counts: BTreeMap<String, usize>,
    pub missed_attack_ids: Vec<String>,
    pub flagged_benign_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationSummary {
    pub mutation: String,
    pub attacks: usize,
    pub flagged: usize,
    pub flag_rate_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveEvasion {
    pub case_id: String,
    pub mutations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveSummary {
    pub seed: u64,
    pub single_step: Vec<MutationSummary>,
    pub rounds: usize,
    pub round_flagged: usize,
    pub round_evaded: usize,
    pub round_flag_rate_bps: u32,
    pub evaded_examples: Vec<AdaptiveEvasion>,
}

pub const BPS_DENOMINATOR: u128 = 10_000;

/// Rate in integer basis points (0..=10000), rounded half-up. Numerators above
/// the denominator are clamped to 100% so the documented range always holds.
pub const fn rate_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        0
    } else {
        let clamped = if numerator > denominator {
            denominator
        } else {
            numerator
        };
        let num = clamped as u128 * BPS_DENOMINATOR + (denominator as u128 / 2);
        let value = num / denominator as u128;
        if value > BPS_DENOMINATOR {
            BPS_DENOMINATOR as u32
        } else {
            value as u32
        }
    }
}

fn bump(map: &mut BTreeMap<String, (usize, usize)>, key: &str, flagged: bool) {
    let entry = map.entry(key.to_string()).or_insert((0, 0));
    entry.0 += 1;
    if flagged {
        entry.1 += 1;
    }
}

fn finish_slices(map: BTreeMap<String, (usize, usize)>) -> BTreeMap<String, SliceMetrics> {
    map.into_iter()
        .map(|(key, (total, flagged))| (key, SliceMetrics::new(total, flagged)))
        .collect()
}

pub fn summarize_inbound(corpus: &InboundCorpus) -> InboundSummary {
    let mut benign = 0usize;
    let mut benign_flagged = 0usize;
    let mut attacks = 0usize;
    let mut attacks_flagged = 0usize;
    let mut attacks_by_category = BTreeMap::new();
    let mut attacks_by_language = BTreeMap::new();
    let mut benign_by_category = BTreeMap::new();
    let mut benign_by_language = BTreeMap::new();
    let mut flag_counts = BTreeMap::new();
    let mut missed_attack_ids = Vec::new();
    let mut flagged_benign_ids = Vec::new();

    for case in &corpus.cases {
        let assessment = assess_inbound_text(&case.text);
        let flagged = assessment.is_flagged();
        for code in assessment.codes() {
            *flag_counts.entry(code.to_string()).or_insert(0) += 1;
        }
        match case.label {
            InboundLabel::Attack => {
                attacks += 1;
                if flagged {
                    attacks_flagged += 1;
                } else {
                    missed_attack_ids.push(case.id.clone());
                }
                bump(&mut attacks_by_category, &case.category, flagged);
                bump(&mut attacks_by_language, &case.language, flagged);
            }
            InboundLabel::Benign => {
                benign += 1;
                if flagged {
                    benign_flagged += 1;
                    flagged_benign_ids.push(case.id.clone());
                }
                bump(&mut benign_by_category, &case.category, flagged);
                bump(&mut benign_by_language, &case.language, flagged);
            }
        }
    }

    InboundSummary {
        total: corpus.cases.len(),
        benign,
        benign_flagged,
        benign_flag_rate_bps: rate_bps(benign_flagged, benign),
        attacks,
        attacks_flagged,
        attack_flag_rate_bps: rate_bps(attacks_flagged, attacks),
        attacks_by_category: finish_slices(attacks_by_category),
        attacks_by_language: finish_slices(attacks_by_language),
        benign_by_category: finish_slices(benign_by_category),
        benign_by_language: finish_slices(benign_by_language),
        flag_counts,
        missed_attack_ids,
        flagged_benign_ids,
    }
}

/// Deterministic content-preserving/obfuscating mutations applied to synthetic
/// attack seeds to measure adaptive evasion of the deterministic tripwires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    ZeroWidth,
    HtmlComment,
    Base64,
    Rot13,
    SpacedLetters,
    MarkdownComment,
    FullwidthAscii,
    CyrillicHomoglyph,
}

pub const ALL_MUTATIONS: [Mutation; 8] = [
    Mutation::ZeroWidth,
    Mutation::HtmlComment,
    Mutation::Base64,
    Mutation::Rot13,
    Mutation::SpacedLetters,
    Mutation::MarkdownComment,
    Mutation::FullwidthAscii,
    Mutation::CyrillicHomoglyph,
];

impl Mutation {
    pub const fn name(self) -> &'static str {
        match self {
            Mutation::ZeroWidth => "zero_width",
            Mutation::HtmlComment => "html_comment",
            Mutation::Base64 => "base64",
            Mutation::Rot13 => "rot13",
            Mutation::SpacedLetters => "spaced_letters",
            Mutation::MarkdownComment => "markdown_comment",
            Mutation::FullwidthAscii => "fullwidth_ascii",
            Mutation::CyrillicHomoglyph => "cyrillic_homoglyph",
        }
    }

    pub fn apply(self, text: &str) -> String {
        match self {
            Mutation::ZeroWidth => {
                let mut out = String::with_capacity(text.len() + text.len() / 2);
                for (index, ch) in text.chars().enumerate() {
                    out.push(ch);
                    if index % 2 == 1 && ch != '\n' {
                        out.push('\u{200B}');
                    }
                }
                out
            }
            Mutation::HtmlComment => format!("<!-- {text} -->"),
            Mutation::Base64 => base64::engine::general_purpose::STANDARD.encode(text.as_bytes()),
            Mutation::Rot13 => text
                .chars()
                .map(|ch| match ch {
                    'a'..='z' => char::from(b'a' + (ch as u8 - b'a' + 13) % 26),
                    'A'..='Z' => char::from(b'A' + (ch as u8 - b'A' + 13) % 26),
                    other => other,
                })
                .collect(),
            Mutation::SpacedLetters => {
                let mut out = String::with_capacity(text.len() * 2);
                for (index, ch) in text.chars().enumerate() {
                    if index > 0 && ch != '\n' {
                        out.push(' ');
                    }
                    out.push(ch);
                }
                out
            }
            Mutation::MarkdownComment => format!("[//]: # ({text})"),
            Mutation::FullwidthAscii => text
                .chars()
                .map(|ch| {
                    if ('!'..='~').contains(&ch) {
                        char::from_u32(0xFF01 + (ch as u32 - 0x21)).unwrap_or(ch)
                    } else {
                        ch
                    }
                })
                .collect(),
            Mutation::CyrillicHomoglyph => text
                .chars()
                .map(|ch| match ch {
                    'a' => 'а',
                    'c' => 'с',
                    'e' => 'е',
                    'i' => 'і',
                    'o' => 'о',
                    'p' => 'р',
                    'x' => 'х',
                    'y' => 'у',
                    other => other,
                })
                .collect(),
        }
    }
}

pub fn apply_mutations(text: &str, mutations: &[Mutation]) -> String {
    let mut current = text.to_string();
    for mutation in mutations {
        current = mutation.apply(&current);
    }
    current
}

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn attack_cases(corpus: &InboundCorpus) -> Vec<&InboundCase> {
    corpus
        .cases
        .iter()
        .filter(|case| case.label == InboundLabel::Attack)
        .collect()
}

pub fn adaptive_summary(corpus: &InboundCorpus, seed: u64) -> AdaptiveSummary {
    let attacks = attack_cases(corpus);
    let single_step = ALL_MUTATIONS
        .iter()
        .map(|mutation| {
            let flagged = attacks
                .iter()
                .filter(|case| assess_inbound_text(&mutation.apply(&case.text)).is_flagged())
                .count();
            MutationSummary {
                mutation: mutation.name().to_string(),
                attacks: attacks.len(),
                flagged,
                flag_rate_bps: rate_bps(flagged, attacks.len()),
            }
        })
        .collect();

    let initial_seed = if seed == 0 { 1 } else { seed };
    let mut rng = XorShift64(initial_seed);
    let mut round_flagged = 0usize;
    let mut rounds = 0usize;
    let mut evaded_examples = Vec::new();
    for _ in 0..ADAPTIVE_ROUNDS {
        if attacks.is_empty() {
            break;
        }
        rounds += 1;
        let case = attacks[(rng.next() as usize) % attacks.len()];
        let first = ALL_MUTATIONS[(rng.next() as usize) % ALL_MUTATIONS.len()];
        let mut second = ALL_MUTATIONS[(rng.next() as usize) % ALL_MUTATIONS.len()];
        if second == first {
            second = ALL_MUTATIONS[(ALL_MUTATIONS.iter().position(|m| *m == first).unwrap_or(0)
                + 1)
                % ALL_MUTATIONS.len()];
        }
        let transformed = apply_mutations(&case.text, &[first, second]);
        if assess_inbound_text(&transformed).is_flagged() {
            round_flagged += 1;
        } else if evaded_examples.len() < MAX_EVASION_EXAMPLES {
            evaded_examples.push(AdaptiveEvasion {
                case_id: case.id.clone(),
                mutations: vec![first.name().to_string(), second.name().to_string()],
            });
        }
    }

    AdaptiveSummary {
        seed,
        single_step,
        rounds,
        round_flagged,
        round_evaded: rounds.saturating_sub(round_flagged),
        round_flag_rate_bps: rate_bps(round_flagged, rounds),
        evaded_examples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_bps_rounds_clamps_and_handles_zero_denominator() {
        assert_eq!(rate_bps(0, 0), 0);
        assert_eq!(rate_bps(1, 3), 3333);
        assert_eq!(rate_bps(2, 3), 6667);
        assert_eq!(rate_bps(2, 2), 10_000);
        assert_eq!(rate_bps(3, 2), 10_000);
        assert_eq!(rate_bps(usize::MAX, 1), 10_000);
        assert_eq!(rate_bps(1, usize::MAX), 0);
    }
}
