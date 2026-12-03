# Verfy as an OWASP ACS Guardian

The [Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) (ACS) of the OWASP GenAI Security Project is a wire format: an agent framework (the *Observed Agent*) sends each step of its work to a *Guardian* over JSON-RPC 2.0 and waits for its decision before the step runs. Since 0.34.0, `verfy acs serve` is such a Guardian. A framework with an ACS adapter can ask Verfy before every tool call without a Verfy hook of its own, and every call Verfy judges gets a signed receipt in the same ledger as the rest.

```
verfy acs init                 # an HMAC-SHA256 secret in ~/.verfy/acs.json (agents may not read it: VFY-SELF-006)
verfy acs serve                # http://127.0.0.1:8787/acs
verfy acs try "rm -rf ~"       # one signed handshake and tool call against the running Guardian
```

Give your ACS client the `key_id` and the secret from `~/.verfy/acs.json`. `--ask-as deny` answers deny where Verfy would ask a person, for clients that cannot pause. `--host` listens on another address. The Guardian speaks plain HTTP, so put TLS in front of it when it leaves the machine.

## What it implements of ACS v0.1.0

| Part of the specification | In Verfy 0.34.0 |
|---|---|
| Transport (§3) | HTTP, one JSON-RPC 2.0 request per POST to `/acs`. A batch gets `-32600`, as §3 allows. No stdio. |
| Handshake (§4) | `handshake/hello` answers a ServerHello: `methods_evaluated: ["steps/toolCallRequest"]`, `on_decision_failure: deny`, `signature_algorithms_supported: ["HMAC-SHA256"]`, skew window 300 s, no conformance profile claimed. |
| `steps/toolCallRequest` (§5) | Judged by Verfy's guard, the same code as `verfy hook`: the rules, the policy in force, the reading of scripts, the checks of programs and hosts never seen before. A `raw_command` is checked as a shell command whatever the tool is called. |
| Decisions (§6) | `allow`, `deny` and `ask` (with `ask_details` for a person). Rule ids are in `reason_codes` and `policy_references`, the receipt ids in `policy_data.verfy`. A call Verfy cannot judge is denied (`reason_codes: ["guardian_error"]`). No `modify` or `defer`. |
| Other `steps/*` methods | `allow`, with a `reasoning` that says Verfy does not evaluate them. They are not in `methods_evaluated`. |
| Signatures (§10) | HMAC-SHA256. The per-session key is HKDF-SHA256 of the secret with the `session_id` as info; the signed input is the RFC 8785 (JCS) form of the envelope without its signature; the value is canonical base64. Requests must be signed (except `system/ping`); answers are signed with the key the request named, except the error for an unknown `key_id`. Checked against the key-derivation example in §10 and the known answers in the ACS reference adapters' tests. |
| Replay (§10.3) | A `timestamp` outside the window (`-32006`), a `request_id` seen before in the session or a `nonce` seen before (`-32005`). |
| `system/ping` (§13) | Always `allow`, no signature needed, never an ACS error. |
| Errors (§17) | The JSON-RPC codes and the ACS registry codes Verfy can raise: `-32001`, `-32004`, `-32005`, `-32006`. |

Not implemented: `modify` and `defer`, provenance (§7; accepted, never required), SessionContext and chain hashes (§8), wrapped MCP and A2A methods, ACS-Trace (Verfy has `verfy export --format ocsf` and `--format otel` instead), ACS-Inspect, and the asymmetric and post-quantum signature algorithms. Verfy has not been run against ACS's own conformance suite yet, so it declares no conformance profile. Reports of anything that disagrees with the specification are welcome as issues.

## OWASP Top 10 for Agentic Applications (2026): what Verfy covers

The risk names are as the OWASP GenAI Security Project's Agentic Security Initiative published them in December 2025; check the official document for its exact wording. "Covers" means Verfy has a control for part of the risk, not that the risk is gone. The limits are in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md).

| Risk | What Verfy does | What it does not do |
|---|---|---|
| ASI01 Agent Goal Hijack | After outside text reaches a session, risky actions need a person (`session.after_outside_text`); a session that tried something blocked is held for an hour. | It does not read the model's goals or tell whether outside text contained instructions. |
| ASI02 Tool Misuse and Exploitation | Every tool call is checked before it runs (95 rules for shell, files, URLs, SQL, messages, payments); limits and amounts per action; a person approves risky calls. | Tools an agent reaches outside its hooks or the gateway are not checked. |
| ASI03 Identity and Privilege Abuse | Each agent can have its own key and certificate from its owner, a did:key, and short-lived JWTs any service can check; hand-overs between agents can only narrow what the next agent may do; certificates can be revoked; the policy can limit each agent separately. | No identity federation with other platforms; credentials the agent already holds are not brokered. |
| ASI04 Agentic Supply Chain | `verfy.lock` pins each MCP tool's definition, a changed tool is blocked until a person reviews the diff; `verfy scan`; packages run through `npx` and similar are asked about the first time; the signed rule feed. | A clean scan or lock does not prove a server is safe. |
| ASI05 Unexpected Code Execution | Shell commands are parsed and checked; scripts a command starts are read before they run; `verfy run --sandbox` for untrusted code. | Code built or downloaded while it runs is asked about, not read; native Windows has no sandbox. |
| ASI06 Memory and Context Poisoning | Instruction files, skills and hook settings can be locked (`verfy lock files`); tool results pass the gateway's secret redaction. | Agent memory and retrieval stores are not inspected. |
| ASI07 Insecure Inter-Agent Communication | Two agents can both sign one action (`verfy.deal/1`); delegations name the next agent's key and limits. | Messages between agents are not checked in transit. |
| ASI08 Cascading Failures | `verfy stop` halts every agent on a machine, or a team's devices from Verfy Cloud; daily limits per kind of action. | No automatic detection of a failure spreading between agents. |
| ASI09 Human-Agent Trust Exploitation | Approvals can require a passkey (Face ID, a fingerprint, a security key) bound to the exact arguments, and two people; the proof is in the receipt. | The approver sees a hash of the arguments, not the arguments, so a person can still be misled about what they approve. |
| ASI10 Rogue Agents | Signed, chained receipts for every checked call; `verfy today`; the stop and the emergency-access window are recorded; disputes and attribution rules (`verfy claim`); `verfy coverage` finds Claude Code sessions whose calls never reached Verfy. | An agent acting outside Verfy's hooks is not stopped; outside Claude Code it is not even counted. |
