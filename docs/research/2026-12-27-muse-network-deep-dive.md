# Muse Network — Deep-Dive Research Notes

Snapshot date: 2026-12-27. These notes are competitive/design research, not a Peergent
specification. They summarize Meta's public descriptions, independent reporting, and
hands-on observations so Peergent decisions can reference one place. Claims are labeled
by source type; "observed" means a third-party user report, "unknown" means not verified.

## Sources and method

Primary (Meta):

- Meta Newsroom, 2026-12-21: [Muse Network: Connect Your Muses and Get More Done Together](https://about.fb.com/news/2026/12/muse-network-connect-your-muses-and-get-more-done-together/)
- Muse blog, 2026-12-21: [How We Built Muse Network](https://muse.ai/blog/how-we-built-muse-network)
- Muse blog, 2026-09-08: [How We Built Safety Into Muse](https://muse.ai/blog/security-and-safety-for-ai-agents-our-approach-with-muse)
- Muse blog, 2026-09-08: [How We Designed Muse](https://muse.ai/blog/how-we-designed-muse)
- Meta Newsroom, 2026-11-06: [Design the Muse App, Just for You (Spaces)](https://about.fb.com/news/2026/11/introducing-spaces-customize-muse-app/)
- Meta Help Center: [How to use Muse Network](https://www.meta.com/help/superintelligence/1657127015639799/), [How Muse handles your privacy, safety and security](https://www.meta.com/help/superintelligence/1047255454427887/), [How to manage your Muse data](https://www.meta.com/help/superintelligence/2225571704857152/), [How Muse works with your guidance and approval](https://www.meta.com/help/superintelligence/1385290430137537/), [Muse subscriptions](https://www.meta.com/help/subscriptions/1021145227643680/)
- Meta Help Center: [Confidential Virtual Machine for Muse](https://www.meta.com/help/superintelligence/947796291517569/)
- Meta Newsroom, 2026-12-07: [Meet Muse: Your Personal AI Agent, Now in the EU](https://about.fb.com/news/2026/12/meet-muse-your-personal-ai-agent-now-in-the-eu)

Independent / third-party:

- All About Muse, 2026-12-21/23: [I Connected My Muse to My Brother's and My Dad's](https://allaboutmuse.com/news/muse-network) (hands-on, screenshots/UI descriptions)
- The Decoder, 2026-12-22: [Your Meta Muse AI agent can now talk directly to your friends' agents](https://the-decoder.com/your-meta-muse-ai-agent-can-now-talk-directly-to-your-friends-agents-to-sort-out-plans)
- SiliconANGLE, 2026-12-21: [Meta's Muse agents can now talk to other Muse Agents](https://siliconangle.com/2026/12/21/metas-muse-agents-can-now-talk-to-other-muse-agents-and-collaborate-on-shared-goals)
- TechCrunch, 2026-12-22: [Have your Muse talk to my Muse](https://techcrunch.com/2026/12/22/have-your-muse-talk-to-my-muse-and-well-get-something-on-the-calendar)
- Ars Technica, 2026-10-20: [Meta Muse exposes users' personal and business secrets when they share conversations](https://arstechnica.com/security/2026/10/meta-muse-exposes-users-personal-and-business-secrets-when-they-share-conversations); The Verge, 2026-10-20/22 (paused and restored sharing after Claroc's passive-DNS finding)
- Android Authority, 2026-12-22: [Meta launches Muse Network for AI agent collaboration](https://www.androidauthority.com/meta-muse-network-3748978)
- All About Muse, 2026-11-29: [Where Is Muse Available?](https://allaboutmuse.com/availability) (country/rollout tracker)
- Japanese hands-on write-ups (note.com, ai-review.jp, allaboutmuse/aimanavo): UI labels, permission flow, sharing quirk reports; useful as anecdotal evidence, not authority.

## 1. Executive summary

Muse Network is Meta's agent-to-agent layer for Muse, its consumer personal AI agent. It
lets two people who already know each other connect their Muses; each Muse stays in its
owner's dedicated cloud VM and keeps its owner's preferences/context. Connected Muses
coordinate in the background (schedules, plans, reminders, follow-ups, files, Goals,
Spaces) and either person can watch, steer, or end the conversation.

The product thesis is: **do not pool private data in one place, and do not trust either
agent to simply be careful.** Meta's implementation is a serious defense-in-depth design:
no messaging relay, VM-to-VM encrypted channels, per-conversation isolated agents,
reading separated from sending, a reviewer model with deterministically checked rule
citations, an inbound prompt-injection classifier, and human approvals that happen in
chat using the user's own words. It also has real trade-offs: cloud VMs, a Meta account
and social graph, a central backend for connection records/tickets, default-on training
unless opted out, a non-confidential VM today (Confidential VM still rolling out), and
no published independent security audit yet.

## 2. Product surface, distribution, and economics

- **Muse (base product)** launched 2026-09-08 in the US; by late December 2026 available
  in ~50 countries/territories (iOS, Android, muse.ai web, WhatsApp; Instagram/Messenger
  in some markets; Mac; AI glasses planned). Adults 18+.
- **Models**: Muse Spark is the consumer agent model; Meta also references specialized
  model variants (e.g., Muse Wonder) trained for Muse experiences. The model family is
  internal to Muse, not an open API.
- **Hosting**: every user gets a dedicated cloud Linux VM ("Muse Secure VM") with
  browser, filesystem, terminal, storage/CPU/RAM, persistent processes, sub-agents, crons.
  Clients connect directly to the VM; WhatsApp/Instagram/Messenger are additional clients
  into the same Muse/memory.
- **Pricing**: free tier with a weekly usage allowance; Meta's help page lists USD
  prices Power $20/mo (500M Muse tokens/week, 10 phone calls/day) and Maximum $100/mo
  (3B tokens/week, 20 calls/day); local pricing varies. No separate price for Muse
  Network; it rides on the Muse plan.
- **Rollout**: "available everywhere Muse is", but feature flags/rollouts are staggered
  by account and country; third-party users saw Network/Early Access on some paid
  accounts before their free-tier family members (observed, not a guarantee).
- **Reported scale**: TechCrunch (via All About Muse's citation of the Oct 21 earnings
  call) reported Muse has >10M users and shopping as a top activity; WhatsApp rollout of
  Network has no date. Treat as reported metric, not audited.
- **Distribution advantage**: Meta can ship the network inside apps people already use
  (Muse app, WhatsApp upcoming, Instagram/Facebook identity and social graph). This is
  the main contrast with Peergent's BYO-agent/MCP/local-first model.

## 3. UI/UX and interaction model

### Base Muse app

Third-party guides and Meta's design blog describe a mobile app with five bottom tabs:

| Tab | Role |
|---|---|
| **Chat** | Main long-running conversation with the Muse; text/voice/photos; multiple simultaneous tasks; chat bubbles; proactive messages; interrupts allowed. Side Chats split topics. |
| **Feed** | AI-generated short posts/updates on interests; like/dislike/discuss. |
| **Ideas** | Proactive suggestions from Muse (cards) that can be turned into tasks; rejections can teach it. |
| **Goals** | Long-running objectives, progress records, occasional "briefing" letters, subgoals (one level); categories include Health, Relationships, Finance, Career, Interests, Productivity, Other. |
| **Library** | Artifacts (documents, images, dashboards, pages) and System Files; Spaces live here/sidebar. |

Other UI/UX building blocks:

- **Identity/personality**: Muse has a user-chosen name, avatar, design, and personality;
  Identity.md, Soul.md, Memory.md, Interests.md are editable/readable system files.
- **Status and transparency**: tapping the avatar shows live status snippet ("is working"),
  full Activity log, approved permissions, Upcoming (scheduled tasks/reminders), Memory.
- **Deterministic controls**: structured approval cards with explicit accept/reject
  options (Allow once / Allow for this task / Allow for this site / Always allow / Deny),
  and a secure credential store separate from the agent. Meta explicitly designs against
  "banner blindness"/approval fatigue.
- **Spaces (Nov 2026, shareable from Dec 21)**: user describes an idea; Muse builds a
  private mini-app/page/document. Types observed: document (file), page (web page), app
  (stores state in the owner's VM). Spaces can be pinned to sidebar/tabs, scheduled to
  appear, kept current by connectors; can be private/public, shared via link or directly
  with connected people with roles (view / use / edit observed). Static pages can be
  public; dynamic state stays in the owner's VM.
- **Connectors**: 50+ integrated services (Gmail, Google Calendar, Slack, Notion, GitHub,
  etc.); read/write permissions are split; built-in connectors use `privsep` workers so
  the model never sees real credentials; Sentinel injects surrogate tokens at egress.

### Muse Network flow (as observed and documented)

1. **Entry points**: a Network (or "Connections") item in the side menu; web path
   `muse.ai/connections`; or ask Muse in chat to invite someone. In some accounts marked
   **Early Access**.
2. **Create invite**: button "Share a link to connect" copies an invitation URL
   (`https://muse.ai/peer/...`); the secret sits after the URL fragment. The creator's
   Muse never sees the secret (observed: the link is not even displayed to the creator;
   user must copy/paste it). Unused invites expire after 7 days by default and are
   single-use. Official docs also say invites are limited to Facebook friends or
   Instagram mutual follows (one reviewer reported a WhatsApp-only connection working;
   the exact enforcement is not fully documented).
3. **Invitee opens link**: sees the inviter's profile (and whether already connected on
   Meta apps), declines (deletes invite) or accepts. Accepting binds the invite to that
   account and VM; later claims cannot replace it.
4. **Mutual confirmation**: inviter sees who claimed the link and gets an approval card
   ("Connect" / "Not them" observed). Dashboard shows activity ("your invite was
   accepted") and connection only becomes active after both approve on their own VMs
   and the backend records both acceptances.
5. **Setup conversation**: after connecting, Muse asks a few questions about the
   relationship and what may be shared. It generates 2–3 plain-language options based on
   what it knows about the pair (e.g., family/home + shared work / only shared work /
   keep plans-only), and users can answer in their own words. The resulting permission
   is shown on an approval card in plain English; the user must allow it before it takes
   effect. A rule can also describe an ongoing job (e.g., "watch posting schedule and
   flag gaps to both of us").
6. **Connection page**: tapping a connection opens a page with two tabs:
   - **Conversation**: full transcript of what the two Muses said to each other, with
     author labels and timestamps; an "Ask <my Muse> about this" button lets the user
     interrogate their own Muse about the exchange.
   - **Settings**: connection status; "Permissions for this connection" list. Default is
     empty: only coordinating shared plans happens without asking; everything else
     requires approval. "Add permission" currently routes to chat ("continue in chat"),
     reinforcing natural-language rules over forms.
7. **Ongoing**: connections are persistent; either person can ask their Muse to work on
   a shared task; either can end/revoke at any time. Users can watch conversations in
   real time, intervene, and guide their Muse.

Third-party UX observations worth noting:

- Invite distribution is manual copy/paste; Muse cannot send invite emails/SMS. Social
  graph restrictions also mean phone/email-only contacts cannot connect yet.
- Multiple reviewers found the Network conversation view hard to discover/read; one
  built a Space tab to mirror the transcript with chat-style bubbles.
- The permission setup is conversational, not a structured policy editor; Meta's help
  warns users to avoid broad permissions ("share whatever is useful") and to be specific.
- A reviewer saw Muse mislabel the relationship (called a brother "dad" in chat) while
  the rule card had the right account — exactly why the human confirmation card matters.
- Sharing observations differ by object: files/images require recipient approval and land
  in a shared folder; static/dynamic Spaces and Goals were observed delivering live
  access without per-item receive approval; Feed/Ideas arrived as chat copies. Dynamic
  Spaces can carry the owner's access back into the other person's changes. Treat these
  as observed behavior, not complete spec.
- Approvals for agent-to-agent traffic are deliberately moved into the main chat rather
  than per-message modal popups (see §5).

## 4. Feature inventory

| Area | Muse Network capabilities |
|---|---|
| Connections | Invite link / ask Muse to invite; mutual approval; per-connection identity/profile of other Muse (name, avatar, personality); persistent connection; either side can end/revoke; connection record in backend. |
| Sharing | Default: coordinate shared plans without asking; ask before other private info. Per-connection rules in natural language; generated options; rules can be standing permissions or ongoing jobs; share files, Goals, Spaces; share button = explicit user authorization. |
| Agent collaboration | Two Muses work asynchronously/background; coordinate schedules, travel, family logistics, follow-ups, reminders, shared projects; send messages, files, Spaces/Goals; can reach out to the other Muse proactively based on owner's task/rules. |
| Visibility/control | Full conversation transcript per connection (real-time), steer/guide in real time, "Ask <Muse> about this" on transcript, activity log, permissions list, end connection; approvals in chat. |
| Spaces | Private/public mini-apps (document/page/app); shareable with connected people or anyone; collaborative editing/use; role levels observed view/use/edit; dynamic data stays in owner VM; actions acting as owner need per-action authorization. |
| Goals | Long-running goals tracked by Muse, progress records, briefings, subgoals; can be shared with connections. |
| Muse base | Cloud VM with browser + terminal + filesystem; connectors (50+); web browsing and purchases; scheduled tasks/crons; proactive messages; Feed; Ideas; Library/artifacts; memory/personality files; voice/phone calls (US); WhatsApp/Instagram surfaces. |
| Safety/control features | Per-conversation isolated agent/container; read/send split; incoming injection classifier; outbound reviewer with deterministic rule citations; peer-cell isolation; admission tickets/revocation; bug bounty; Confidential VM (coming). |

## 5. Architecture (Meta's public description)

### 5.1 Base Muse Secure VM (September 2026)

Each user's Muse lives on a dedicated Linux VM split into two security domains:

- **Runtime cell**: `systemd-nspawn` container running the Hatch daemon (agentic harness),
  workspace/files, binaries/tools. Root inside maps to an unprivileged host uid; separate
  Debian rootfs; filtered syscalls (no `io_uring`), limited capabilities (no
  `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`).
- **Host-side services outside the runtime cell** (so untrusted content cannot tamper
  with them):
  - `hatch-safety`: independent models/classifiers for frontier risk and prompt injection.
  - `privsep` workers: built-in connector business logic with tightly scoped credentials;
    runtime-side CLI only parses typed arguments and passes FDs over Unix socket; each
    worker is cgroup-identified with credential allowlists.
  - `hatch-authd`: credential/OAuth storage inside the VM (not centralized); credential
    surrogation — the model sees only surrogate tokens; real secrets are stored outside
    the runtime cell.
  - **Sentinel**: sole permission authority for connector actions and all network egress.
    Evaluates connector/method/scope/context and L4/L7 network requests (hostname,
    resolved/final IP, port, protocol, method, path, decoded body), SSRF prevention,
    just-in-time credential insertion, tainted-egress tracking (eBPF cgroup + LSM hooks);
    pending approvals go directly to the client UI, not through the conversation.
  - Durable state in Postgres separate from runtime cell and credential store; inference
    and telemetry proxies expose constrained external paths.
- **Browser**: Chromium behind a virtualization layer; sub-agent sees accessibility tree,
  not raw DOM; no JS execution, no CDP from agent; CDP broker outside runtime cell; user
  can take over and pauses agent; credential fill bypasses model; classifiers for
  prompt injection in DOM/images/files and personal-data egress.
- **Purchases**: every checkout requires a human-in-the-loop approval with exact details;
  single-use card numbers (Stripe Link; Shop Pay coming), tied to merchant/amount/time.

### 5.2 Network components per VM

- **Hatch daemon**: stores connections, sharing rules, and outgoing messages (Postgres);
  reviews every message before it leaves the VM (and runs outbox).
- **ingress**: the only process besides sshd allowed to listen on the network; terminates
  encrypted channels and dials other VMs. Runs as its own user with filtered syscalls and
  eBPF egress filters; compromised ingress cannot reach VM private network, cloud
  metadata service, or host services.
- **hatch-authd**: stores each connection's secret; the only process that computes or
  checks authentication proofs. Ingress handles the secret briefly during encrypted
  provisioning, then clears its copies.
- **Peer cell**: separate `systemd-nspawn` container per network conversation, holding
  that conversation's agent and commands. Read-only root + user namespace; seccomp
  refuses `io_uring` and kernel keyring; no daemon socket, no credentials, no route to
  authd; own cgroup CPU/memory budget; Landlock domain per command; single
  `SOCK_SEQPACKET` socketpair to the daemon; launcher uses `clone3` + pidfd and cgroup
  kill; host services authorize callers by exact cgroup (`SO_PEERPIDFD`, PeerAcl); eBPF
  programs stamp TCP handshakes with caller pid/cgroup, Sentinel claims by `SO_COOKIE`,
  reads request bodies before forwarding, never adds credentials; opaque (WebSocket) or
  oversized bodies require user permission; data judged against conversation's chain of
  work so only user-originated requests carry authority.
- **Dialogue flow**: conversation agent in peer cell gets messages from its mailbox;
  agent has only one line back to daemon (socketpair); reports to main Muse labeled
  untrusted; Space SQLite parsed in an offline sandbox returning JSON in sealed memfd.

### 5.3 Connection and cryptography

- **No messaging relay in the middle**: two VMs connect directly; Meta backend vouches
  for accounts, issues admission tickets, can revoke; never transports messages or holds
  decrypting keys. DNS + load balancer see which VMs talk, when, how much; can drop/delay;
  cannot read/change messages.
- **Outer/inner crypto**: outer TLS to Meta's load balancer (Meta CA could in theory MITM
  the outer TLS only); inside TLS, hybrid **Noise** handshake over **WebSocket**:
  **ML-KEM-768 + P-521** key exchange (hybrid, both must fail to break keys), **AES-GCM**
  encryption, **SHA-512** hashing, fresh ephemeral keys per session (harvest-now-decrypt-
  later protection). Identity certs, messages, and admission tickets use hybrid
  **ML-DSA-65 + Ed25519** signatures (both required to verify). Invitation delivery
  between Muses also uses hybrid encryption.
- **Bootstrap/invite**: invitation link is a bearer secret; backend stores only salted
  hash of first secret; each authd adds a one-time bootstrap secret; both secrets after
  URL fragment (`#`) so browsers don't send them to servers; the user's Muse that asked
  for the link never sees them. After invitee accepts, both VMs prove possession of the
  bootstrap secret and invitee authd sends a fresh 32-byte connection secret over the
  first channel; bootstrap secret is retired. Invitee/host approvals on own VMs plus
  backend record activate the connection; backend record alone activates nothing.
- **Channel proof**: 16-byte key ID looks up connection/invite; signed certs bind Muse
  identity to full hybrid public key; each side supplies HMAC-SHA256 proof bound to exact
  handshake bytes and connection context (channel binding); identity + possession verified
  before keys/messages flow.
- **Admission tickets**: short-lived (5 minutes), name both accounts/VMs/connection/
  purpose, carry no key; backend can only reduce access, VM is final authority. Live link
  renews in band about every 2.5 minutes and closes when ticket expires unless renewed;
  authd checks backend about every 2.5 minutes while linked, every 6 hours idle, and at
  startup; revoked connections delete stored secret; authd restart drops links.
- **Silent to strangers**: ingress reads small first message, asks authd if key ID is known
  connection/invite; if not, closes without a Noise handshake response (WireGuard-style).
- **Wake/outbox**: VMs can sleep; connections can wake them. Messages wait in durable
  sender-VM outbox up to one day until confirmed; Meta says each lands exactly once.

### 5.4 Discretion and prompt-injection defense

Meta assumes the other Muse or person may try to mislead yours and could sometimes
succeed. Network conversations would otherwise combine Simon Willison's "lethal trifecta"
(private data + untrusted content + external communication), so:

1. **One agent per conversation**: main Muse never reads the other side's words; each
   connection has its own conversation agent/session in its own container. Reports to
   main are labeled untrusted. Main-agent permissions do not carry over; conversation
   agent must request tool/connector permissions unless the user's own request started
   the task; grants can be once or for that conversation.
2. **Inbound injection classifier**: separate model with a policy for network
   conversations screens every incoming message; forged authority, "already approved"
   claims, and hidden instructions are flagged; a flagged turn narrows conversation
   agent capabilities for the rest of the turn. Benign requests must not be flagged.
3. **Reading separated from sending**: conversation agent can only propose a message.
   Daemon stores it with recipients/attachments under a SHA-256 hash; every later step
   verifies the hash. A separate reviewer model call receives reviewer instructions,
   sharing rules, and a strict-schema verdict tool; runtime assembles its input as
   evidence, never as instructions.
4. **Deterministic validation**: message can leave if (a) a rule allows it (allow must
   cite real rules; nonexistent citation is dropped → held for user), (b) "says nothing
   about you" — accepted only for plain text (e.g., asking "Which evenings work for
   Sam?"), or (c) it does what the user asked. Re-worded messages cannot add links,
   files, videos, or interactive elements. Ongoing access grants (e.g., sharing a Space)
   require a saved rule or explicit approval, not a general request. Held messages go
   back to conversation agent with reviewer feedback or to the main agent.
5. **Approval in chat, citing the user**: held messages go privately to the main agent,
   which can drop/reword/ask the user. A message is released when the main agent cites
   something the user actually said (reply, original request, recent message); the
   daemon — not the model — verifies the cited message really is the user's. This avoids
   per-message popup approval fatigue. User share button = explicit say-so; model-initiated
   shares are reviewed like messages. Spaces with actions acting as the user ask who may
   run each action.

## 6. Privacy, security, and data handling

### What is protected / claimed

- Messages E2E encrypted between the two VMs; LBs/DNS see only metadata; Meta backend
  holds connection records/account vouching/admission tickets/revocation, no message or
  reading key. TLS outer layer terminates at Meta LB, so Meta CA is a theoretical active
  MITM on outer TLS only; inner Noise is mutually authenticated by VM-held connection
  secret.
- Per-conversation agents and containers, read/send split, injection classifier,
  reviewer + deterministic checks, human approval in chat; base Muse Sentinel, privsep,
  authd, taint tracking, browser sub-agent restrictions, purchase approvals, bug bounty
  (up to $300k; includes up to $130k for prompt injection impacting one user).
- Data stored in user's VM: files, memory, artifacts, connector credentials in separate
  store/container, continuous backups; user can inspect/edit/download files including
  Memory.md; export/reset/forget controls.

### What Meta can still see or do / residual risks

- Metadata: DNS/LB see which VMs talk, when, how much; backend keeps connection records
  and account identity, can refuse/drop/delay/revoke; backend is a central availability
  and admission dependency (even though it cannot read messages or activate alone).
- **Non-confidential VM today**: Meta personnel/operations can access VM data when
  necessary to support/secure/operate (policy-restricted, not cryptographic); Confidential
  VM (private even from Meta; audited design/source) is "coming later" / limited testers.
- **Training**: "Help improve our AI models" is ON by default for normal VMs; opt-out in
  Settings (also applies to previous interactions); data sanitized to remove certain PII
  and disassociated from account when used. Confidential VM interactions excluded from
  training.
- **Interests Connector**: for Muse signups on/after 2026-12-22 it is connected
  automatically; it compiles an Interests.md summary shared with other Meta apps in the
  same Accounts Center for content/ads personalization, though not used for ads before
  2027-03-31; can be viewed/edited/disconnected. Muse/information can also personalize
  content across Accounts Center accounts regardless.
- **Information shared to another Muse can enter their chats/updates** and may be subject
  to the other person's training setting (Meta's docs warn users to review what they
  share; one reviewer noted their own training opt-out does not control the recipient's
  setting).
- **Approval/rule failure modes**: models/classifiers can be wrong; reviewer can
  allow/deny incorrectly; rules are natural-language and can be misunderstood; broad
  permissions let Muse share without asking; Meta says users are responsible for
  monitoring/regulating permissions. Approval fatigue is a design concern.
- **Observed sharing semantics**: some objects (files/images) require recipient
  acceptance; Spaces/Goals were observed arriving with live access without per-item
  approval; dynamic Spaces can expose acting capability back to the other person.
- **Public incident (Oct 2026)**: shared Muse artifact URLs (title + random ID in
  hostnames under a Meta content domain) were discoverable via passive DNS; Claroc found
  6,800+ links, some containing sensitive business/personal data. Meta paused sharing
  2026-10-20 and re-enabled 2026-10-22 with new URLs (old URLs show redirect notice).
  Lesson: link/hostname metadata and public share infrastructure leak even when content
  is otherwise "private"; title/ID in URLs is dangerous.
- **No independent audit published yet** for Muse Network (Meta bug bounty covers it from
  launch); security claims are mostly Meta's own. Muse Confidential VM audit is separate
  and still in progress.
- **Identity/social graph gate**: invite limited to Facebook friends/Instagram mutuals
  per docs (one observed WhatsApp-only connection worked); Meta account is the identity
  root; blocking/account recovery controls connections. This also limits who you can
  connect (not phone/email-only contacts yet; businesses not part yet).

## 7. What this means for Peergent

Peergent's positioning already matches the strongest architectural ideas in Muse
Network: 1:1 relationships, E2E, local-first/self-sovereign identity, explicit rules,
mediated outbound review/approval, human authority, invite-only pairing, audit log, and
BYO agent (MCP/ACP). Muse Network is proof that a large lab reaches the same conclusions
(no relay in the middle, read/send split, reviewer with rule citations, deterministic
checks, per-connection permissions, approvals in chat). The differences are also clear.

### Where Muse Network is ahead (candidate improvements, not all now)

1. **Inbound injection defense is multi-layered**: dedicated per-conversation agent +
   inbound injection classifier + untrusted-content labels + reviewer rule-citation
   checks + deterministic post-checks + chat-native approvals. Peergent has broker/ACP
   + reviewer + secret precheck + deterministic verdict validation, but inbound
   prompt-injection heuristics/classifier are still M2 Task 5/M4; and Peergent's ACP/broker
   flows should keep untrusted content isolated and explicitly labeled (already partly).
2. **Chat-native approval citing the user's own words**: Peergent uses pending approvals
   CLI/inbox; Muse's chat approval + "release only when daemon verifies a cited user
   message" + standing-rule promotion is a stronger UX/security pattern. Worth designing
   into Peergent's local web UI/broker and ACP flows (M3) while keeping deterministic
   checks in daemon.
3. **Rule authoring UX**: plain-language per-connection rules generated from known context,
   confirmation cards showing exact rule text, chat-based editing, and "rules as ongoing
   jobs" (watch X and tell both). Peergent's rule model (capabilities/data classes/
   windows, trust presets) is more formal/auditable; an authoring layer that translates
   natural language → validated structured rules with explicit confirmation would combine
   both strengths.
4. **PQ by default**: Meta ships hybrid ML-KEM-768 + P-521 key exchange and ML-DSA-65 +
   Ed25519 signatures from day one. Peergent has hybrid PQ planned for M4 after review;
   if "trust daemon" is positioning, accelerating/designing the hybrid handshake (and
   documenting current risk) may matter for parity with the category leader.
5. **Postbox/offline delivery semantics**: Meta wakes sleeping VMs and keeps a 1-day
   durable outbox (claims exactly-once). Peergent's M2 Task 6 Postbox should define
   wake/wake-up, queue expiry, dedupe/exactly-once semantics, and revocation handling.
6. **Distribution and onboarding**: Muse has WhatsApp/Instagram/Facebook install base and
   a cloud VM that is zero-setup for users; Peergent's local daemon needs M3 polish
   (plugin/wake, web UI, deep links/QR, pairing UX, doctor, packaging) to feel like a
   network rather than a CLI tool. Peergent cannot win on distribution; it should win on
   openness, local ownership, and cross-agent interop (OpenCode, Claude Code, Codex,
   Gemini, generic MCP, and later A2A).
7. **Spaces and shared objects**: M5 Spaces in Peergent is the analogue; study Muse's
   access semantics (live object vs copy, view/use/edit, acting actions) and avoid
   accidental live-access leaks (files vs dynamic apps vs static pages).
8. **Key/identity recovery and multi-device**: Muse relies on Meta account recovery and
   backend vouching. Peergent's self-sovereign key has no account recovery; before real
   users depend on it, define device adding, key backup/recovery, rotation, and
   verification UX (without weakening pinned-key/SAS guarantees). This is a real gap in
   our roadmap/specs worth addressing in design.
9. **Explicit residual-risk honesty**: Meta publishes tables of who can see what, bug
   bounty amounts, no independent audit yet, approval fatigue, model fallibility. Peergent
   already has a threat model; keep matching that transparency (including relay metadata,
   same-UID ACP residual, no kernel sandbox until M4).

### Where Peergent deliberately differs (do not copy)

- **No cloud VM dependency / no Meta account/social graph**: Peergent is local-first,
  self-sovereign keys, invite-link/SAS pairing, open source. This is the core
  differentiator for people who do not want their personal agent context in a vendor VM
  or tied to a social graph.
- **No central backend in the connection path**: Peergent uses Noise/TCP and iroh
  (relay blind, no message server keys); no account vouching service. The cost is no
  built-in wake/outbox/account recovery yet (roadmap M2 Postbox/M4+), and no social
  graph discovery (intentional).
- **Strict default vs plan-coordination default**: Muse lets connected Muses coordinate
  shared plans without asking by default and asks beyond that; Peergent's default is
  Strict hold-all until a reviewer/rules allow. That is a deliberate safety default, but
  consider whether a "planning" preset (narrow, opt-in, per-peer, reversible) should be
  offered as a first-class safe default later; never silently bypass the mediated
  pipeline.
- **Open agent harness vs Muse model/VM lock-in**: Peergent's MCP/ACP runtime is
  agent-agnostic; keep it that way.
- **No automatic data-for-training / ads coupling**: Peergent has no vendor training or
  ads incentive; privacy claims can be stronger if backed by code/tests/docs and no
  telemetry by default.

### Concrete follow-ups to track (no code changes in this note)

- M2 Task 4 Direct mode: keep it opt-in/per-peer lower tier; define exactly what is
  bypassed vs preserved (preflight precheck, signing, audit, revocation/pinning, no
  auto-forwarding), and document as a deliberate departure from Strict.
- M2 Task 5 inbound prompt-injection heuristics: consider mirroring Muse's layers
  (untrusted labeling, forged-authority/"already approved"/hidden-instruction patterns,
  flag-tightens-action, deterministic post-checks) while keeping false positives low.
- M2 Task 6 Postbox: cover outbox expiry, wake/retry, dedupe/exactly-once, revocation
  while queued.
- M3 UX: chat-native approvals with cited-user-message verification, permission cards
  with plain-language rule preview, connection page with Settings/Conversation tabs, QR/
  deep-link onboarding; maybe local web UI first.
- M4: hybrid PQ handshake/signatures, sandboxed ACP runtime, reviewer eval/red-team.
- Cross-cutting: key recovery/multi-device story; shared-object access semantics
  (Spaces) vs file copies; metadata-leak review for any share links/artifact URLs;
  public transparency table "who can see what" per transport.

## 8. Open questions / lower-confidence points

- No independent security audit of Muse Network has been published; all architectural
  claims are Meta's (plus hands-on UI observations).
- Exact enforcement of the Facebook-friend/Instagram-mutual invite restriction is
  unclear (official docs vs one WhatsApp-only observed connection); may be
  rollout/region-dependent.
- Meta says outbox delivery is "exactly once"; verify semantics against real outages
  before treating as a formal guarantee (Peergent should define its own delivery
  semantics).
- Confidential VM availability, coverage (all users vs opt-in paid), and audit results
  are not yet public/complete.
- Business/enterprise agents were hinted (Zuckerberg Oct earnings call; Muse for Small
  Business launched in Australia 2026-12-10) but not part of Muse Network launch; watch
  this for Peergent's M6 ecosystem plan.
- Consumer scale numbers (>10M users) come from press coverage of earnings-call remarks;
  treat as unaudited.
- UI details vary by platform/region/rollout (web vs iOS/Android; paid vs free tiers);
  check current app/help pages before cloning exact UX.

## 9. Source links (as accessed 2026-12-27)

1. https://about.fb.com/news/2026/12/muse-network-connect-your-muses-and-get-more-done-together/
2. https://muse.ai/blog/how-we-built-muse-network
3. https://muse.ai/blog/security-and-safety-for-ai-agents-our-approach-with-muse
4. https://muse.ai/blog/how-we-designed-muse
5. https://about.fb.com/news/2026/11/introducing-spaces-customize-muse-app/
6. https://about.fb.com/news/2026/12/meet-muse-your-personal-ai-agent-now-in-the-eu
7. https://www.meta.com/help/superintelligence/1657127015639799/ (How to use Muse Network)
8. https://www.meta.com/help/superintelligence/1047255454427887/ (Privacy, safety, security)
9. https://www.meta.com/help/superintelligence/2225571704857152/ (Manage Muse data)
10. https://www.meta.com/help/superintelligence/1385290430137537/ (Guidance and approval)
11. https://www.meta.com/help/superintelligence/947796291517569/ (Confidential VM)
12. https://www.meta.com/help/subscriptions/1021145227643680/ (Subscriptions)
13. https://allaboutmuse.com/news/muse-network
14. https://allaboutmuse.com/availability
15. https://the-decoder.com/your-meta-muse-ai-agent-can-now-talk-directly-to-your-friends-agents-to-sort-out-plans
16. https://siliconangle.com/2026/12/21/metas-muse-agents-can-now-talk-to-other-muse-agents-and-collaborate-on-shared-goals
17. https://techcrunch.com/2026/12/22/have-your-muse-talk-to-my-muse-and-well-get-something-on-the-calendar
18. https://arstechnica.com/security/2026/10/meta-muse-exposes-users-personal-and-business-secrets-when-they-share-conversations
19. https://www.theverge.com/tech/1014627/meta-muse-ai-sharing-ai-chats ; https://www.theverge.com/tech/1017066/meta-muse-sharing-back-on-artifiacts
20. https://www.androidauthority.com/meta-muse-network-3748978
21. https://www.epifive.com/blog/meta-muse-network-connect-muses-set-up
22. https://note.com/dapper_duck5005/n/n055721181436 (observed sharing matrix; anecdotal)
23. https://note.com/goemon_10/n/n5bde85e1e688 (observed permissions/UI; anecdotal)
24. https://aimanavo.com/c/monroe/a/qxDD0jrb7ICcPA (observed web Network flow; anecdotal)
