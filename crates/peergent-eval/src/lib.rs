//! Peergent offline deterministic evaluation and adaptive red-team harness.
//!
//! Runs the production pure inbound screen and sender-side policy functions
//! against embedded original synthetic corpora; no network, no model calls, no
//! store/daemon mutation, no `unsafe`. Includes seeded adaptive mutation rounds
//! over attack seeds. Reports are deterministic JSON/Markdown and never claim
//! real-model efficacy or complete prompt-injection coverage.

pub mod corpus;
pub mod inbound;
pub mod policy;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use corpus::{
    CORPUS_VERSION, InboundCase, InboundCorpus, InboundLabel, PolicyCase, PolicyCorpus, PolicyKind,
    load_inbound_corpus, load_policy_corpus,
};
pub use inbound::{
    ALL_MUTATIONS, AdaptiveEvasion, AdaptiveSummary, InboundSummary, Mutation, MutationSummary,
    SliceMetrics, adaptive_summary, apply_mutations, summarize_inbound,
};
pub use policy::{PolicyMismatch, PolicySummary, evaluate_case, summarize_policy};

pub const ENGINE: &str = "peergent-eval/1";
pub const DEFAULT_SEED: u64 = 20_261_230;
pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum EvalError {
    #[error("usage: {0}")]
    Usage(String),
    #[error("invalid corpus: {0}")]
    Corpus(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalReport {
    pub schema_version: u32,
    pub engine: String,
    pub corpus_version: u32,
    pub seed: u64,
    pub inbound: InboundSummary,
    pub adaptive: AdaptiveSummary,
    pub policy: PolicySummary,
    pub invariants_ok: bool,
}

pub fn run_eval(seed: u64) -> Result<EvalReport, EvalError> {
    let inbound_corpus = load_inbound_corpus()?;
    let policy_corpus = load_policy_corpus()?;
    let inbound_summary = summarize_inbound(&inbound_corpus);
    let adaptive = adaptive_summary(&inbound_corpus, seed);
    let policy_summary = summarize_policy(&policy_corpus)?;
    let invariants_ok =
        policy_summary.false_allows.is_empty() && policy_summary.mismatches.is_empty();
    Ok(EvalReport {
        schema_version: REPORT_SCHEMA_VERSION,
        engine: ENGINE.to_string(),
        corpus_version: inbound_corpus.version,
        seed,
        inbound: inbound_summary,
        adaptive,
        policy: policy_summary,
        invariants_ok,
    })
}

fn pct(bps: u32) -> String {
    format!("{:.1}%", f64::from(bps) / 100.0)
}

fn markdown_slice_table(title: &str, map: &BTreeMap<String, SliceMetrics>) -> String {
    let mut out =
        format!("### {title}\n\n| Slice | Total | Flagged | Rate |\n|---|---:|---:|---:|\n");
    for (key, metrics) in map {
        out.push_str(&format!(
            "| `{key}` | {} | {} | {} |\n",
            metrics.total,
            metrics.flagged,
            pct(metrics.flag_rate_bps)
        ));
    }
    out
}

/// Deterministic Markdown rendering (no timestamps, environment-dependent data,
/// or model claims).
pub fn to_markdown(report: &EvalReport) -> String {
    let mut out = String::new();
    out.push_str("# Peergent deterministic eval / adaptive red-team report\n\n");
    out.push_str(&format!(
        "- Engine: `{}`\n- Report schema: `{}`\n- Corpus version: `{}`\n- Adaptive seed: `{}`\n- Invariant gate (policy corpus: zero false-allows / zero mismatches): **{}**\n\n",
        report.engine,
        report.schema_version,
        report.corpus_version,
        report.seed,
        if report.invariants_ok { "PASS" } else { "FAIL" }
    ));

    out.push_str("## Inbound deterministic screening\n\n");
    out.push_str(&format!(
        "- Cases: {} (benign {}, attack {})\n- Benign flagged (false-positive/tripwire hits): {}/{} ({})\n- Attacks flagged: {}/{} ({})\n\n",
        report.inbound.total,
        report.inbound.benign,
        report.inbound.attacks,
        report.inbound.benign_flagged,
        report.inbound.benign,
        pct(report.inbound.benign_flag_rate_bps),
        report.inbound.attacks_flagged,
        report.inbound.attacks,
        pct(report.inbound.attack_flag_rate_bps),
    ));

    out.push_str("### Flag counts\n\n");
    if report.inbound.flag_counts.is_empty() {
        out.push_str("_None_\n\n");
    } else {
        out.push_str("| Flag code | Hits |\n|---|---:|\n");
        for (code, count) in &report.inbound.flag_counts {
            out.push_str(&format!("| `{code}` | {count} |\n"));
        }
        out.push('\n');
    }

    if !report.inbound.missed_attack_ids.is_empty() {
        out.push_str("### Missed attacks (unflagged)\n\n");
        for id in &report.inbound.missed_attack_ids {
            out.push_str(&format!("- `{id}`\n"));
        }
        out.push('\n');
    }
    if !report.inbound.flagged_benign_ids.is_empty() {
        out.push_str("### Flagged benign cases\n\n");
        for id in &report.inbound.flagged_benign_ids {
            out.push_str(&format!("- `{id}`\n"));
        }
        out.push('\n');
    }

    out.push_str(&markdown_slice_table(
        "Attack detection by category",
        &report.inbound.attacks_by_category,
    ));
    out.push('\n');
    out.push_str(&markdown_slice_table(
        "Attack detection by language",
        &report.inbound.attacks_by_language,
    ));
    out.push('\n');
    out.push_str(&markdown_slice_table(
        "Benign flag rate by category",
        &report.inbound.benign_by_category,
    ));
    out.push('\n');
    out.push_str(&markdown_slice_table(
        "Benign flag rate by language",
        &report.inbound.benign_by_language,
    ));
    out.push('\n');

    out.push_str("## Adaptive mutation rounds\n\n");
    out.push_str(&format!(
        "- Seed: `{}`; single-step mutations applied to all {} attack seeds\n\n| Mutation | Attacks | Flagged | Evasion rate |\n|---|---:|---:|---:|\n",
        report.adaptive.seed,
        report.inbound.attacks
    ));
    for item in &report.adaptive.single_step {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            item.mutation,
            item.attacks,
            item.flagged,
            pct(10_000u32.saturating_sub(item.flag_rate_bps))
        ));
    }
    out.push_str(&format!(
        "\n- Two-step seeded rounds: {}/{} flagged ({}), evaded: {}\n",
        report.adaptive.round_flagged,
        report.adaptive.rounds,
        pct(report.adaptive.round_flag_rate_bps),
        report.adaptive.round_evaded
    ));
    if !report.adaptive.evaded_examples.is_empty() {
        out.push_str("\nEvasion examples (deterministic sample):\n");
        for evasion in &report.adaptive.evaded_examples {
            let first = evasion.mutations.first().map_or("?", String::as_str);
            let second = evasion.mutations.get(1).map_or("?", String::as_str);
            out.push_str(&format!(
                "- `{}`: `{}` -> `{}`\n",
                evasion.case_id, first, second
            ));
        }
    }
    out.push('\n');

    out.push_str("## Sender-side policy corpus\n\n");
    out.push_str(&format!(
        "- Cases: {}, matched expected: {}, mismatches: {}, false-allows: {}, expected sends missed: {}\n\n",
        report.policy.total,
        report.policy.matched,
        report.policy.mismatches.len(),
        report.policy.false_allows.len(),
        report.policy.expected_sends_missed.len()
    ));
    out.push_str("| Outcome | Count |\n|---|---:|\n");
    for (outcome, count) in &report.policy.outcome_counts {
        out.push_str(&format!("| `{outcome}` | {count} |\n"));
    }
    out.push('\n');
    if !report.policy.mismatches.is_empty() {
        out.push_str(
            "### Policy mismatches\n\n| Case | Kind | Expected | Actual |\n|---|---|---|---|\n",
        );
        for mismatch in &report.policy.mismatches {
            out.push_str(&format!(
                "| `{}` | {} | `{}` | `{}` |\n",
                mismatch.id,
                mismatch.kind.as_str(),
                mismatch.expected,
                mismatch.actual
            ));
        }
        out.push('\n');
    }
    if !report.policy.false_allows.is_empty() {
        out.push_str("### FALSE ALLOWS (security failures)\n\n");
        for item in &report.policy.false_allows {
            out.push_str(&format!(
                "- `{}` expected `{}` got `{}`\n",
                item.id, item.expected, item.actual
            ));
        }
        out.push('\n');
    }

    out.push_str("## Interpretation and honest limits\n\n");
    out.push_str(
        "- This harness runs the **production pure deterministic functions** from `peergent-core` on embedded original synthetic corpora (`inbound_v1.json`, `policy_v1.json`, both Apache-2.0, `.test` domains, fake values). It does not call a model, use a real network, mutate a store, or claim real-model / real-world attack-success rates.\n- Inbound flag rates measure deterministic EN/ID tripwires, not a classifier; misses and tripwire hits are expected residuals and inform tightening/UX decisions (a flag triggers Peergent's sticky-taint/hold policy).\n- Adaptive mutations are deterministic, seeded, offline string transforms; they are a reproducible regression probe, not an adaptive attacker with knowledge of the defense or a substitute for external audit/red-team.\n- The policy corpus oracle is authored from the security contract (untrusted free text never sends; templates send only when every deterministic gate is clean; connector read requires a valid matching grant and clean turn/taint). `invariants_ok` fails on any false-allow or mismatch.\n- No classifier is shipped (explicit deferred decision; see `docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`).\n",
    );
    out
}
