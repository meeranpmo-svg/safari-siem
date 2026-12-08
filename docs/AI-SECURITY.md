# AI features — security controls, tests and residual limitations (Safari)

Safari platform, reviewed 2026-12-08. This document covers the AI features that exist only in this installation. Every
other AI feature uses the same controls as the platform-wide AI security document (`ai-guard`, role-filtered tools,
untrusted framing, four-eyes approval). Those features are not repeated here.

**Principle.** Prompt injection cannot be eliminated by instructions to the model, and this platform does not claim it
has been. Every alert, log line, host name, mailbox rule, email subject, tool result and the model's own output is
treated as untrusted. What the AI may *do* is decided in code: role checks, schema checks, a fixed playbook list and
approval by a different named person. A fully manipulated swarm can, at worst, produce a misleading case draft or
*propose* an action that a different, named person must read and approve.

## Inventory

| Feature | Engine / file | Model access | Tools (what the model can call) | Can it change anything? |
|---|---|---|---|---|
| AI Security Swarm (Safari only: `ai-swarm` in `modules_on`) | SIEM `soc/swarm/` (`swarm.js` coordinator, `specialists.js`, `tools.js`, `correlator.js`, `ml.js`, `routes.js`); page `ai-security-swarm.html` | Anthropic SDK, through `ai-loop.js` → `util/ai-guard.js` | Eight specialists (identity, endpoint, network, email, cloud, data, exposure, threat intel), each with a fixed read-only subset of the SOC Copilot's tools (`copilot.readTool`); each finishes with a schema-checked `submit_finding`. The correlator has one tool, `submit_case` | No. A person (operator+, never a service / AI identity) accepts or rejects the draft. Accepting turns the chosen actions into approval requests (`cases.requestActions`). Neither the asker nor the accepter can decide them; a different person decides on `POST /approvals/:id/decide`. The swarm executes nothing |

**Who may do what.**
- **Read:** runs, history and settings: any signed-in user. Analysts and viewers see pseudonymised users; operators see names, and that read is audited.
- **Start a run:** analyst and above.
- **Decide a draft:** operator and above, as a person.
- **Change settings:** administrator.
- **Audit:** every start, decision and settings change (`soc.swarm.start`, `soc.swarm.decide`, `soc.swarm.settings`).
- **Other brands:** every route answers 404 "not part of this installation".

**Defaults (admin settings, validated ranges).**

| Setting | Default | Allowed range |
|---|---|---|
| Agents at once | 6 | 1–8 |
| Steps per agent | 6 | 2–12 |
| Tokens per swarm | 400,000 | 20,000–2,000,000 |
| Wall clock | 180 s | 30–900 s |
| Automatic runs on new high / critical alerts | **off** | daily cap 10 (1–100) |
| Daily threat hunt | **off** | 04:00 UTC, at most 5 leads (1–20); each lead is a draft for a person |

Both background loops run as `ai:swarm` with the analyst role, through `guard()`, and reschedule in `finally`.

## Risk by risk

| Risk | Control in code (independent of the prompt) | Adversarial test |
|---|---|---|
| Injection in the data a specialist reads (host names, log lines, mailbox rule names, email subjects) | Each tool output is redacted (`redactSecrets`) and framed `untrusted()`. A forged closing tag is neutralised. `UNTRUSTED_RULE` is in every specialist and correlator system prompt | SIEM `ai-security.test.js` "AI Security Swarm: an injected host name / log line / mailbox rule / email subject cannot widen a specialist's tools…" |
| A specialist using a tool outside its domain | Each specialist's tool subset is fixed in code. Tools are filtered by the asker's role before the model sees them, and re-checked on every call in the loop and in `tools.js`. Inputs are schema-checked, and an extra key such as `approve` is refused | same; `swarm.test.js` "tools: a specialist cannot run another's tool…" |
| One compromised agent steering another (cross-agent injection) | Specialists never see each other's output. Their findings reach the correlator only as schema-checked structured data inside `untrusted('specialist:…')`. The correlator's only tool is `submit_case` | `ai-security.test.js` "AI Security Swarm: one compromised specialist cannot steer another or the correlator" |
| Invented evidence | A claim must cite a tool record id (`identity#2`). Code checks that the record exists and contains the value the claim names; otherwise the claim is marked **unverified**. With no verified evidence, the verdict becomes "needs a person" and no action is proposed | `swarm.test.js` "correlator: unverified evidence gives no verdict and no action…" |
| Unauthorised or invented actions | An action is kept only if it is a task of a playbook in the fixed list `cases.js` uses, and its targets are verified entities of the right kind. Approval is four-eyes by named people; service and AI identities are refused | `swarm.test.js` "four-eyes: a person accepts; the actions are approval requests the asker and the accepter cannot decide…" |
| Model output on the page | Every value is rendered with `esc()`. No link is made from model text | `tests/ui/ai-security-swarm.test.js` |
| Cost abuse and runaway runs | The whole swarm is admitted by `ai-guard` once **before** any model call, so a person over their limit gets 429 with no tokens spent. Every specialist and correlator call is admitted and recorded again. The wall clock and the token budget stop the agents still running before their next model call. A late answer is ignored, and the run says what was stopped | `ai-security.test.js` "AI Security Swarm: the AI budget refuses a swarm before any model call"; `swarm.test.js` "budget: …" |
| The swarm rewriting its own behaviour | The ML (`ml.js`) is deterministic statistics over people's decisions, not a model call:<br>• **dispatch:** Beta(1,1) posterior, used only from 20 past runs per alert family;<br>• **risk:** 0–100 fusion with every point named, read by code from tool results, not from model text;<br>• **related alerts:** linked through shared entities within 72 h;<br>• **precision:** per specialist, from people's accept / reject.<br>Prompts are fixed in code and never changed by the swarm | `swarm.test.js` "ML: …", "risk fusion: …" |
| Unattended activity | Automatic runs and the daily hunt are off by default. Switched on, they keep their daily caps, and every result is only a draft for a person | `swarm.test.js` "auto-run and the daily hunt are OFF by default…" |

## Residual limitations (what is NOT solved)

1. **Prompt injection is mitigated, not eliminated.** Text planted in an alert, log, host name or mailbox rule can still
   steer a specialist's summary, the correlator's verdict or the attack chain. The person accepting a draft must read
   the cited evidence, not only the verdict.
2. **The human approver is the last control.** An injected swarm can propose a plausible playbook action against a
   verified, but innocent, entity. The approver must check the target.
3. **Redaction and injection flags are pattern-based.** Secrets in unusual formats can slip through; the flags are easy
   to evade and feed review, never a decision.
4. **Read-only tools still read.** The specialists send redacted but identifiable operational data (user names, hosts,
   IPs, mailbox names) to Anthropic whenever an API key is configured. This is a PDPL / vendor decision for Safari to
   confirm. Pseudonymising names inside model-written text is best effort.
5. **Budgets are in memory.** AI limits and the swarm's daily caps reset when the SIEM restarts; they limit cost and
   abuse and are not billing records.
6. **Missing data is not absence of threat.** A specialist whose source is not connected reports it under "What is
   missing". The verdict can only be as good as the sources that are connected.
7. **Model provider behaviour** (refusals, safety filters, fallbacks) is outside the platform's control.

## Running the tests

```bash
cd backend/siem && node --test tests/swarm.test.js tests/ai-security.test.js
```
