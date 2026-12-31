# Prompt-injection defenses without a classifier — 2026 landscape and Peergent decision

**Date:** 2026-12-30
**Status:** research memo + decision record (branch `m4-security-hardening`, base
`4932dbb`; unreleased, no tag).
**Decision:** **Do not ship an ML/classifier for inbound prompt injection in the current
M4 scope.** The classifier remains deferred/out of scope after reviewing the 2026
non-classifier landscape and classifier benchmark evidence. Peergent instead keeps and
tightens its deterministic/architectural defenses (Rule of Two, sticky taint + turn
correlation, exact-hash human approval, privilege-separated connector worker, ACP
sandbox/egress mediation, fail-closed policy boundaries), plus two low-risk
defense-in-depth improvements documented in §6 (sanitized untrusted prompt rendering and
per-run nonce delimiters in the broker prompt).

This memo is evidence for the decision and an input to
[`docs/security/2026-12-30-m4-audit-readiness.md`](../security/2026-12-30-m4-audit-readiness.md).
It does not claim the external security audit or the M4 exit gate is complete.

---

## 1. Executive summary

- **Consensus in 2026:** prompt injection is not solved by detection. OWASP
  LLM01:2026 states LLMs make no architectural distinction between instructions and
  data and that *"no reliable prevention mechanism exists today"*; defense must be
  **architectural rather than interceptive**, constraining what a possibly-compromised
  model may do and what its outputs may reach.
- **Popular open-source and research defenses without a classifier:**
  1. **Meta Agents Rule of Two** (Oct 2025; adopted as a floor by OWASP LLM01:2026 and
     Databricks' 2026 agent-security guide): allow at most two of (A) untrusted input,
     (B) sensitive data/systems, (C) state change/external communication per session;
     all three require human-in-the-loop or equivalent supervision.
  2. **Deterministic policy enforcement at action boundaries** (OWASP #4; OWASP AI Agent
     Security Cheat Sheet): keep credentials/state-change capability in application
     code, route privileged calls through a policy engine that re-validates intent and
     arguments at execution time, bind approval to the exact action, consume approvals
     atomically, fail closed.
  3. **Privilege separation / Dual-LLM** (Willison; Google ADK 2026; CaMeL): the model
     that plans never sees untrusted data, and the model/harness that reads untrusted
     data cannot act; schema-validated interfaces between them.
  4. **Capability / information-flow tracking** (Google DeepMind CaMeL, FIDES, TokenTaint,
     RTBAS): untrusted data cannot affect control flow; flow tags/policies gate tool
     calls. Strong guarantees in research but higher implementation/utility cost.
  5. **Deterministic reference monitors** (Progent, ToolFence, APEX, FORGE, MCP-Secure):
     tool-call allowlists, scoped/read-only defaults, approval-gated privilege
     elevation, authorization contracts compiled before untrusted execution.
  6. **Design patterns** (arXiv 2506.08837): action-selector, plan-then-execute, dual
     LLM, code-then-execute, context minimization, constrained/structured outputs.
  7. **Human-in-the-loop with exact rendered action**, least privilege, sandboxing,
     egress allowlists, provenance labeling/spotlighting (defense-in-depth, not a
     guarantee), invisible-character sanitization, and monitoring/audit.
- **Classifier evidence remains mixed and UX-risky:** a Nov 2026 independent benchmark
  found new smaller models (Wolf Defender, Horizon small, Apache-2.0) ahead on
  multilingual held-out prompts (~9/10 attacks at ~3% benign held-out false positives),
  while the widely known Llama Prompt Guard 2 was weak on held-out indirect/multilingual
  attacks (86M: 39/270; 22M: 2/270) and nearly blind to document/tool-output injection;
  ProtectAI v2/PIGuard failed benign false-positive bars; models often flag encodings
  by form (e.g., base64) rather than intent; PIDS-Bench shows aggregate F1 hides
  hard-benign FPR and obfuscation/distribution-shift failures. Adding a model would add
  weights/sidecar/RAM/latency, false-positive holds and reset friction, and operational
  complexity while not closing the architectural gap.
- **Peergent already implements the load-bearing controls** from this landscape. The
  remaining engineering-owned improvement from the research is small, deterministic,
  and classifier-free: sanitize untrusted peer text rendered into model prompts and
  replace the broker's static untrusted-content delimiter with a per-run random nonce
  (already done in ACP).

---

## 2. Sources and method

Primary/authoritative sources consulted (December 2026):

- OWASP Gen AI Security Project, **LLM01:2026 Prompt Injection** —
  https://genai.owasp.org/llm2026/llm012026-prompt-injection (prevention/mitigation
  items #1–#11; threats; "architectural rather than interceptive"; Rule of Two as a
  floor; adaptive-attack warning citing Nasr et al.).
- OWASP Cheat Sheet Series, **AI Agent Security Cheat Sheet** (2026) —
  https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
  (tool scoping/least privilege, tool authorization middleware, pre-execution hooks,
  high-impact action integrity, output validation pipeline, memory, monitoring,
  multi-agent, data classification, adversarial validation evidence, third-party
  skills).
- Meta AI, **Agents Rule of Two: A Practical Approach to AI Agent Security**
  (2025-10-31) — https://ai.meta.com/blog/practical-ai-agent-security/ (A/B/C
  properties, examples, limitations, human-in-the-loop).
- Debenedetti et al., **Defeating Prompt Injections by Design (CaMeL)** — IEEE 2026 /
  arXiv 2503.18813; code: https://github.com/google-research/camel-prompt-injection
  (Apache-2.0) (capability/flow policies, 77% vs 84% AgentDojo tasks under attack,
  utility/token cost).
- Beurer-Kellner et al., **Design Patterns for Securing LLM Agents against Prompt
  Injections**, arXiv 2506.08837v2 (2025) — six patterns, ten case studies, usability
  warnings about confirmation fatigue.
- OWASP Gen AI / industry research pointers reviewed for comparison: Progent
  (symbolic privilege rules; AgentDojo indirect-injection success 39.9% → 1.0%),
  ToolFence (typed authorization blueprint + deterministic monitor), APEX
  (authorization contract before untrusted execution), TokenTaint (token-level
  provenance/taint), FIDES/IFC, AttriGuard/CapLite, MCP-Secure, OpenClaw PRISM;
  Simon Willison's Dual-LLM pattern and "lethal trifecta" framing.
- Classifier landscape evidence (for the rejected alternative): independent Nov 2026
  comparison of eight classifiers on shared prompts —
  https://aiteardown.dev/posts/prompt-injection-classifiers-compared; PIDS-Bench
  (https://ieeexplore.ieee.org/document/11670335; code/data
  https://github.com/ShirePyDev/Prompt-Injection-Detection-System); AltayBench
  (https://huggingface.co/datasets/AltaySec/altaybench); PINT
  (https://github.com/CheckPointSW/pint-benchmark); Llama Prompt Guard 2 model cards
  (Meta/Llama); Protect AI LLM Guard archived notice
  (https://github.com/protectai/llm-guard, archived 2026-07-09); PIGuard
  (https://github.com/leolee99/PIGuard, ACL 2025).

Method: read the primary guidance and benchmark pages, compare mechanisms by threat
model, guarantees, utility/UX cost, operational weight, and openness/licensing; map
each control to the current Peergent code/protocol with file/test references; verify
all claims against this repository before writing the audit-readiness matrix. Online
benchmark numbers are third-party measurements (not reproduced here) and carry the
limitations stated by their authors (small held-out sets, LLM-generated prompts, thin
Spanish evidence, public-set label noise, model-card training overlap).

---

## 3. What the 2026 non-classifier literature converges on

### 3.1 OWASP LLM01:2026 control list (summary)

1. **Constrain model role/capabilities in the system prompt** — declarative allow/deny;
   partial control only, must be paired with privilege controls.
2. **Strict output schema + validation in trusted application code** — structural
   validation, not a second LLM call; catches format violations, not semantics.
3. **Filter at every modality boundary** — text/image/audio; modality-specific
   classifiers/filters are evadable; low-resource/code-mixed inputs degrade accuracy.
4. **Credentials/state-change in application code, least privilege per operation,
   deterministic policy engine re-validating intent/arguments at execution time** —
   load-bearing.
5. **Strip tag-block, variation-selector and zero-width characters at every ingest and
   render boundary** — invisible smuggling carries instructions/exfiltration bytes.
6. **Structurally separate, provenance-labeled external content channel** — reduces
   non-adaptive success only; attackers can mimic static marking (StruQ bypassed under
   adaptive attack).
7. **Explicit human confirmation before privileged/irreversible/externally visible
   actions, showing the exact rendered action** — not a summary; invisible-character
   smuggling can make display differ from execution; approval fatigue is real.
8. **Budget capabilities with Rule of Two as a floor** — [A,B,C] needs per-action
   human approval; [A,B]/[A,C] need explicit residual-risk assessment.
9. **Treat agent memory writes as privileged operations** — log cause, classify,
   approval for instruction-bearing persistent memories.
10. **Pin/sign/verify MCP servers and third-party tool packages; audit tool
    descriptions; monitor composition.**
11. **Test against adaptive attackers with the deployed defense disclosed** — reject
    static-only ASR claims (Nasr et al. 2025 reported >90% adaptive ASR for most of 12
    recent defenses despite near-zero static ASR).

### 3.2 Meta Agents Rule of Two (2025-10-31)

Within one session an agent should satisfy **no more than two** of:

- **[A]** can process untrustworthy inputs (peer text, retrieved content, tool output);
- **[B]** can access sensitive systems or private data;
- **[C]** can change state or communicate externally.

If all three are needed, the agent may not operate autonomously without supervision
(human-in-the-loop approval or equivalent). The framework is explicitly a **floor**,
not a substitute for least privilege or defense-in-depth; it is silent on autonomy
depth and lower-consequence injection (misinformation, spam). It is inspired by the
Chromium Rule of Two and Simon Willison's lethal trifecta (A+B+C). Databricks' 2026
security guide and OWASP LLM01:2026 adopt it as a practical capability-budgeting floor.

### 3.3 Design patterns (arXiv 2506.08837) and CaMeL / IFC

- **Six patterns:** action-selector (user picks from a trusted action set),
  plan-then-execute (control flow fixed from trusted query before untrusted data
  enters), LLM map-reduce (quarantined processing of untrusted items, deterministic
  reduce), dual-LLM (privileged planner never sees untrusted data; quarantined LLM has
  no tools), code-then-execute (trusted planner emits constrained code, untrusted data
  only fills variables), context-minimization (strip untrusted inputs from later
  stages).
- **General best practices in the paper:** action sandboxing, strict data formatting,
  user permissions, user confirmation (with explicit warning about fatigue/ignoring
  prompts), data/action attribution.
- **CaMeL (Google DeepMind):** extracts control/data flow from the trusted user query,
  enforces capability policies over tool calls; solves 77% of AgentDojo tasks with
  provable security in its threat model (vs 84% undefended), but requires rewriting
  the agent and costs roughly 2.8× input tokens / 2.7× output tokens in reported
  analyses. FIDES/IFC and newer monitors (Progent/ToolFence/APEX) trade some of that
  overhead for narrower deterministic enforcement at the tool boundary.
- **Practical takeaway:** choose an application-specific pattern; combine patterns;
  no single pattern is sufficient; user confirmation is a safety/UX trade-off, not a
  free win.

---

## 4. Deterministic boundary monitors and open-source practice

- **Progent / ToolFence / APEX / FORGE / MCP-Secure** all share one structure: a
  **deterministic reference monitor** outside the model enforcing scoped/least
  privilege or symbolic/typed policies at the tool-call boundary (approval binding/
  consumption details vary by system). Reported results are strong in their benchmarks
  (e.g., Progent 39.9% → 1.0% AgentDojo indirect-injection success; APEX 0% ASR on
  five of six benchmarks) while reducing the utility/token cost of full IFC.
- **Dual-LLM / privilege separation** is being demonstrated in agent frameworks (e.g.,
  2026 work implementing P-LLM/Q-LLM boundary control through Google ADK callbacks and
  schema-validated outputs); the same principle appears in Peergent's split between
  the model (no send authority, no credentials) and deterministic daemon/store policy.
- **OWASP AI Agent Security Cheat Sheet practices already common in mature agents:**
  tool allowlists/parameter constraints enforced at runtime; credentials added only
  after authorization; approval bound to actor/tool/target/normalized parameters/
  expiry and single-use atomic consumption; fail closed on missing/malformed policy;
  output validation pipeline (structure → authorization → budget → destination →
  tool result → response); pre-execution hooks that check the actual action and fail
  closed; memory writes treated as privileged/human-approved; monitoring emitted from
  the execution component; third-party skills/tools pinned by content hash and
  reviewed as software.
- **Spotlighting/provenance labeling** (Microsoft Research) and input delimiters are
  **defense-in-depth only**: OWASP #6 notes adaptive attackers mimic static marking
  schemes; Willison's "delimiters won't save you" applies to static delimiters. A
  per-run random nonce boundary (as Peergent's ACP already uses) raises the bar
  against naive delimiter spoofing but is still not a security boundary; policy
  remains authoritative.

---

## 5. Classifier alternative — pros/cons and why it is not shipped now

**Pros of adding a small local classifier:** could catch some unseen multilingual or
paraphrased injections before they reach the model; would add flags to the existing
deterministic+taint pipeline; evaluated 2026 small models (Wolf Defender / Horizon
small, Apache-2.0) show materially better multilingual held-out detection than older
public models.

**Cons / evidence against shipping now:**

- **Detection gap on real indirect injections:** in the Nov 2026 comparison, Prompt
  Guard 2 86M caught 39/270 held-out attacks and almost none of the BIPIA/InjecAgent
  document/tool-output injections; 22M caught 2/270. Wolf Defender/Horizon small led
  at ~9/10 held-out attacks but still missed ordinary-request-style injections,
  early-turn/gradual escalation, and had ~3% held-out benign FPR (Horizon flagged
  17/100 clean emails; both flagged most harmless base64). Benchmark limitations
  include LLM-authored held-out prompts, thin Spanish data, small sets, and training
  overlap on public sets.
- **PIDS-Bench (2026):** aggregate F1 hides hard-benign FPR and distribution-shift
  failures; in their sweep no internal detector reached F1 ≥ 0.95 together with
  externally-sourced hard-benign FPR ≤ 0.10; several external classifiers degraded on
  obfuscated/domain-shift splits (patterns varied by model).
- **UX cost:** any classifier flag enters Peergent's existing sticky-taint policy
  (holds tools/auto-draft/templates until a human resets), so false positives create
  visible friction and trust loss on ordinary multilingual conversations; low-resource
  languages/code-switching are precisely where false positives/negatives cluster.
- **Operational/security weight:** model weights (tens to hundreds of MB), a local
  inference sidecar, RAM/CPU/latency budgets, packaging on three platforms, license/
  gated-download review (Prompt Guard 2 is gated Llama 4 Community License; the
  popular ProtectAI/LLM Guard stack is archived/unmaintained), supply-chain pinning,
  and a separate evaluation/corpus effort. This is a multi-task project, not a quick
  add-on.
- **Architecture principle:** OWASP LLM01:2026 explicitly says defense is
  architectural rather than interceptive; a classifier cannot substitute for the
  deterministic boundaries Peergent already has. Adding it now would increase attack
  surface and maintenance while leaving the real guarantee unchanged.

**Revisit criteria (if ever):** an opt-in, non-default, isolate-able sidecar with
hash-pinned weights; warning/audit-first mode that does not block automation on
low-confidence flags; measured low hard-benign FPR on our own multilingual corpus
(including Indonesian/code-switching/emoji/encoding) before any tighten-only
integration; clear owner/budget; and a new design/plan/review cycle. The classifier
stays out of the current M4 scope.

---

## 6. Peergent mapping and improvements adopted

| OWASP LLM01:2026 control | Peergent implementation (current) | Residual / note |
|---|---|---|
| #1 role/capability limits | Free text always held; fixed human templates only; broker has one typed read tool; ACP deny-all; six restricted MCP tools; connector grants bounded | Model prompt limits are defense-in-depth, not authority |
| #2 strict output schema + trusted validation | Strict serde/tag checks for broker/reviewer actions, templates, connector protocol, MCP args; unknown fields/keys rejected; deterministic policy evaluates before action | Schema-valid output can still be semantically malicious — policy/approval gate it |
| #3 modality boundary filtering | Text-only 8,000-char cap; deterministic EN/ID flags (union, tighten-only); offsets bounded; `HiddenContent` flags invisible/HTML comment tricks | Attachments/images/multimodal not shipped; M5 must add modality handling before exposing |
| #4 credentials/state in app code + deterministic policy engine | Secrets only in vault/worker (no model/daemon access); broker/legacy tools gated per query; atomic store consume/reserve/queue/drain fences; exact-hash approvals; fail-closed on unconfirmed `Completed` write; connector worker privilege-separated | Same-UID host boundary; linearization between transactional fence and network write; documented |
| #5 invisible-character handling | Deterministic `HiddenContent` flags; CLI/web display escape controls/bidi/zero-width/tag/VS chars; **improvement added:** untrusted peer content is sanitized before model prompt rendering (strip invisible/bidi/tag/VS/format chars, normalize controls), covering broker/reviewer/ACP peer context | Raw transcript still stored for human evidence; M5 renderers must reuse safe display helpers |
| #6 provenance-labeled channel | Prompts label peer text untrusted and carry deterministic flag codes; ACP uses per-run random nonce delimiters; **improvement added:** broker prompt now uses per-run random nonce BEGIN/END markers | Labeling/delimiters are defense-in-depth; deterministic policy does not rely on model obedience |
| #7 exact human confirmation | Local TTY `send`; web/CLI approval shows exact stored draft/hash/trigger, optional reason; `expectedDraftHash`; claim id atomic; approvals never authorize next call; ACP/MCP cannot approve | Approval fatigue/social engineering; same-UID keylogger/session theft |
| #8 Rule of Two floor | Pure `peergent_core::taint` truth table (all 3 legs → approval), sticky conversation taint latch, persisted flags authoritative, turn-correlated read/template fences, hostile-taint blocks tools/templates/auto-draft | Coarse relationship/turn taint, not per-value IFC/CaMeL; template steering on eligible unflagged templates |
| #9 memory writes privileged | No agent-writable memory; rules/templates/jobs/approvals/first-party records are human-only local gestures; inbound flags/latches only human-cleared (or tied flagged approval) | Future Spaces/attachments/memory features must preserve human-only writes |
| #10 tool/MCP integrity | Own local MCP server (six fixed tools, restricted `AgentHandle`), adapter static bundles/hook tests, connector vault/worker protocol strict, supply-chain `cargo-deny` CI | No third-party MCP/tool marketplace support yet; if added, require pin/sign/description review |
| #11 adaptive red-team/evidence | Synthetic red-team baseline + M4 exit evidence, transparency canary, chaos/fuzz/seeded loops, internal adversarial review/delta, offline deterministic eval/adaptive harness (`crates/peergent-eval`); 867 workspace tests (post-red-team, 2026-12-31); CI Linux sandbox/AppArmor/systemd + supply-chain job | External independent audit/adaptive campaign still open; no claim of complete adaptive immunity |

Additional research mapping: Peergent's ACP sandbox/egress + connector worker + human
approval already realize Rule of Two/dual-LLM/least-privilege patterns; no full CaMeL
interpreter is present (deliberate — tool surface is one read tool + fixed templates;
revisit only when M5 expands tools/attachments/multi-agent).

**Improvements adopted in this phase (TDD, no new runtime dependency beyond existing
workspace `uuid` for broker nonce):**

1. `peergent_core::inbound::sanitize_untrusted_prompt_text` — pure reusable sanitizer
   used by broker peer rendering and reviewer request construction (peer text and draft
   parts); preserves visible multilingual letters/lines while intentionally stripping
   ZWJ/ZWNJ, emoji variation selectors, and bidi/zero-width/format/tag characters
   (joined emoji/Persian ZWNJ orthography lose those marks in model prompts only; stored
   transcripts remain raw), normalizes CRLF/CR, replaces other controls with `?`, maps
   line/paragraph separators to `\n`.
2. Broker prompt per-run nonce boundaries (`uuid` v4) matching ACP's existing pattern,
   so peer content cannot predict/close the untrusted-message delimiter; updating
   `llm_contract` and `inbound_defense_flow` assertions and adding a spoof/randomness
   test.

These are consistent with OWASP #5/#6 and cannot break policy authority; they do not
replace or weaken any deterministic check.

---

## 7. Decision

1. **Classifier: deferred / not shipped in M4.** No model weights, sidecar, new ML
   dependency, or classifier-driven UX is added. M4 exit documentation treats this as
   an explicit accepted decision/residual, not as a completed gate item.
2. **Continue with deterministic/architectural controls** and the two prompt-boundary
   improvements above; keep the audit-readiness mapping and residual register current.
3. **Next product-security work after audit readiness** should target deterministic
   tool-boundary/provenance policy for the M5 surfaces that actually expand
   capabilities (real calendar connectors, attachments/images, Spaces), rather than
   classifiers.
4. **No M4 tag or M5 start claim** until external audit (and remaining gate decisions)
   are resolved.

---

## 8. Pros/cons summary of approaches considered

| Approach | Security guarantee | UX/utility | Engineering weight | Decision |
|---|---|---|---|---|
| **Deterministic/architectural controls (chosen)** — Rule of Two, taint/turn fences, exact approval, privilege separation, sandbox/egress, prompt sanitization/nonces | Bounds blast radius and blocks unapproved auto-send/tool use regardless of model behavior; no false-positive holds added by a model | Low friction on ordinary 1:1 chat; human approval already required for free text; no model download/RAM | Mostly already built; small deterministic additions + docs | **Chosen** |
| Add local classifier sidecar | Probabilistic; misses indirect/adaptive/multilingual cases; adds new false-positive hold path | Adds false-positive friction, latency, model setup/ops weight | High (weights/sidecar/eval/licensing/packaging) | Rejected for current scope |
| Full CaMeL/FIDES per-value IFC | Strongest provable guarantees in its threat model | Utility/token cost; rewrite of agent/tool interface | Very high | Rejected now; revisit if tool surface grows |
| Start M5 product work before audit closure | None; violates milestone gate | — | — | Rejected |

---

## 9. Limitations of this memo

- Online sources are third-party/benchmark reports, not independent lab
  reproductions; benchmark numbers are quoted with their stated limitations and may
  change as models/datasets evolve. OWASP/AISVS pages are guidance, not certification.
- Peergent is not externally audited; this memo is internal research/decision support,
  not a security certification or a substitute for the open external audit item.
- The prompt-boundary improvements are defense-in-depth at the model level; the
  authoritative security boundary remains deterministic policy + human approval +
  sandbox/privilege separation. No claim of "prompt injection solved" is made.
