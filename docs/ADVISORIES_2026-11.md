# What three national agencies recommended in November 2026, and where this repository already answers

Sources, all published 23–27 November 2026:

- **Switzerland, NCSC** — five confirmed attacks carried out with AI agents; three targeted critical
  infrastructure operators and two of those succeeded; the agents change method when defended and leave
  less time to react. Security advisory `26-ki-agenten-1`.
- **Italy, CSIRT Italia** — bulletin BL01/261123: AI-directed agents compromised a large number of systems
  within hours, in parallel, chaining vulnerabilities, misconfigurations and stolen credentials.
- **UK, NCSC** — guidance on defending against agentic attacks: since September 2026 a marked rise; the
  frameworks are noisy, which helps defenders; detection depends on context (origin, frequency, volume,
  order), and honeytokens are recommended to catch and slow agents.

The three lists of controls overlap. Below is each recommendation and the artefact in this repository that
implements it — or the honest gap.

| Recommendation (agency) | Where it is here | Honest gap |
|---|---|---|
| decoys / honeytokens to catch agents (UK) | `tripwire/canary.py` — planted credential-shaped tokens, **10 points, critical on its own** (`detect.py` rule `canary_used`) | the operator must plant them; a token nobody deployed detects nothing |
| watch unusual behaviour and data volume, correlate logs, bursts of requests and high error rates (CH, UK) | `mandate/agentwatch.py` (velocity, low-and-slow, UA flip, tool switch) + `tripwire/detect.py` (`path_burst`, `auth_failure_streak`, `wide_probe`) | **data volume** (bytes out) is not a signal yet: logs rarely carry `body_bytes_sent` in our formats. Named here so it is not assumed |
| credentials reused across addresses (IT) | rule `key_across_addresses` (one key, ≥3 addresses, ≥25% failures) and `key_probing` | cannot see keys that never fail |
| agents reusing API specs to find unknown paths (CH, IT) | rule `spec_derived_novel_path` — first appearance of a path within 60 s of a spec fetch, one per document | needs the spec in the docroot to be linked from the site |
| detect the switch of tools/browser fingerprint (CH) | `ua_flip` (desktop↔mobile claim in ≤300 s), `tool_switch` (browser→curl in 15 min) | a single rule is weak by design and weighted as such (2 points) |
| block only on evidence, not on behaviour alone (all three warn against false positives) | `deny_evidence` refuses to block on behaviour or volume. Only credential evidence denies: `canary_used`, `key_probing`, `auth_failure_streak`, `key_across_addresses`. `spec_derived_novel_path` and `docs_link_follow` are in `BEHAVIOUR_RULES` - they alert and never deny, even at `high`. | blocking itself is the operator's edge |
| reduce exposure, MFA/passkeys, least privilege (CH, UK) | outside this repository — that is `gama-mandate` (passkey approvals, policy limits) and the operator's ingress | not something a log analyser can enforce |

## What this mapping is not

It is not a claim that this repository would have stopped those five Swiss attacks. We have no incident
data from them, and a log-based detector sees only what reaches the log. What it does claim, with tests:
the two signals the agencies call decisive — **decoys** and **spec-derived novel paths** — are implemented
and measured, and blocking requires cumulative evidence rather than a single noisy rule.

## The number worth repeating

Italy's bulletin describes mass compromise **within hours**, in parallel. Our corpus measurement says a
behaviour-only detector flags about **64 of 80** attack sessions at the high tier and **0 of 360** benign
sessions (`tools/measure.py`), which is why the canary rule is weighted 10: time is the constraint, and a
planted token is the only signal that does not need a baseline first.

_Compiled 28 Nov 2026 from the three advisories; article summary: The Hacker News, 27 Nov 2026._
