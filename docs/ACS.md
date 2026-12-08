# Verfy as an OWASP ACS Guardian

The [Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) (ACS) of the OWASP GenAI Security Project is a wire format: an agent framework (the *Observed Agent*) sends each step of its work to a *Guardian* over JSON-RPC 2.0 and waits for its decision before the step runs. Since 0.34.0, `verfy acs serve` is such a Guardian. A framework with an ACS adapter can ask Verfy before every tool call without a Verfy hook of its own, and every call Verfy judges gets a signed receipt in the same ledger as the rest.

```
verfy acs init                 # an HMAC-SHA256 secret in ~/.verfy/acs.json (agents may not read it: VFY-SELF-006)
verfy acs serve                # http://127.0.0.1:8787/acs
verfy acs try "rm -rf ~"       # one signed handshake and tool call against the running Guardian
```

Give your ACS client the `key_id` and the secret from `~/.verfy/acs.json`. `--ask-as deny` answers deny where Verfy would ask a person, for clients that cannot pause. `--host` listens on another address. The Guardian speaks plain HTTP, so put TLS in front of it when it leaves the machine.

## What it implements of ACS v0.1.0 (since 0.55.0)

ACS v0.1.0 has no official conformance suite yet (its `docs/spec/conformance.md` says one is planned), so a profile is self-declared. Verfy accepts `acs-core` and `acs-audit` when a client asks for them; the table says how each requirement is met and which test checks it (`tests/test_release_034.py`, `tests/test_release_055.py`).

| Requirement | In Verfy |
|---|---|
| Transport (§3) | HTTP, one JSON-RPC 2.0 request per POST to `/acs`. A batch gets `-32600`, as §3 allows. No stdio. |
| Handshake (§4) | `handshake/hello`: `methods_evaluated` lists every hook with a decision and `protocols/MCP/tools/call`; `on_decision_failure: deny`; HMAC-SHA256; skew window 300 s; `profiles_accepted` is the client's `profiles_supported` that are `acs-core` or `acs-audit`. |
| Hooks (§5) | All 19. Decisions: sessionStart, turnStart and subagentStart are denied while `verfy stop` covers the agent; agentTrigger from `a2a_inbound` or `external_event` marks the session; userMessage and agentResponse have secrets masked (MODIFY); knowledgeRetrieval, memoryContextRetrieval and toolCallResult have text written as instructions removed (MODIFY) and mark the session, and secrets masked; memoryStore refuses instructions (memory poisoning), secrets, and memory that outlives a session that read instructions; skillRegister and skillLoad refuse a skill whose body or digest changed; toolCallRequest is Verfy's guard with data lineage. subagentStop, skillUnload, turnEnd and sessionEnd are recorded (audit only). |
| Dispositions (§6) | `allow`, `deny`, `modify` (structured `redactions`), `ask` (`ask_details`), and `defer` (`--ask-as defer`: `human_approval`, 300 s, then deny). `--no-modify` turns each MODIFY into a DENY with `modify_unsupported`, for clients that cannot apply one. Rule ids are in `reason_codes` and `policy_references`, receipt ids in `policy_data.verfy`. A step Verfy cannot judge is denied (`guardian_error`). |
| SessionContext (§8) | Each steps/* request is a ContextEntry: `entry_hash = SHA-256(JCS(entry without entry_hash and previous_hash) ‖ previous_hash bytes)`, the first with no `previous_hash`, each with `request_hash` (SHA-256 of the JCS form of the params: ACS-Audit). The head is `chain_hash` in every steps/* answer. A request whose `metadata.session_state.chain_hash` is not the head is denied with `chain_mismatch`. |
| Wrapped MCP | `protocols/MCP/tools/call` is judged as a toolCallRequest. Other MCP methods and A2A are not wrapped. |
| Signatures (§10) | HMAC-SHA256, the per-session key HKDF-SHA256 of the secret with the `session_id` as info, over the JCS form of the envelope without its signature; requests must be signed (except `system/ping`); answers are signed. |
| Replay (§10.3) | A `timestamp` outside the window (`-32006`), a `request_id` seen before in the session or a `nonce` seen before (`-32005`). |
| `system/ping` (§13) | Always `allow`, no signature needed. |

Not implemented: ACS-Provenance (provenance is accepted, never required), ACS-Trace (Verfy exports OCSF and OpenTelemetry from its ledger instead: `verfy export --format ocsf|otel`), ACS-Inspect (AgBOM), ACS-Crypto (ML-DSA), the stdio transport, and wrapped A2A. The chain is kept in the Guardian's memory, so a restart starts each session's chain again. Reports of anything that disagrees with the specification are welcome as issues.

## OWASP Top 10 for Agentic Applications (2026): what Verfy covers

The risk names are as the OWASP GenAI Security Project's Agentic Security Initiative published them in December 2025; check the official document for its exact wording. "Covers" means Verfy has a control for part of the risk, not that the risk is gone. The limits are in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md).

| Risk | What Verfy does | What it does not do |
|---|---|---|
| ASI01 Agent Goal Hijack | After outside text reaches a session, risky actions need a person (`session.after_outside_text`); a session that tried something blocked is held for an hour. | It does not read the model's goals or tell whether outside text contained instructions. |
| ASI02 Tool Misuse and Exploitation | Every tool call is checked before it runs (95 rules for shell, files, URLs, SQL, messages, payments); limits and amounts per action; a person approves risky calls. | Tools an agent reaches outside its hooks or the gateway are not checked. |
| ASI03 Identity and Privilege Abuse | Each agent can have its own key and certificate from its owner, a did:key, and short-lived JWTs any service can check; hand-overs between agents can only narrow what the next agent may do; certificates can be revoked; the policy can limit each agent separately. | No identity federation with other platforms; credentials the agent already holds are not brokered. |
| ASI04 Agentic Supply Chain | `verfy.lock` pins each MCP tool's definition, a changed tool is blocked until a person reviews the diff; `verfy scan`; packages run through `npx` and similar are asked about the first time; the signed rule feed. | A clean scan or lock does not prove a server is safe. |
| ASI05 Unexpected Code Execution | Shell commands are parsed and checked; scripts a command starts are read before they run; `verfy run --sandbox` for untrusted code. | Code built or downloaded while it runs is asked about, not read; native Windows has no sandbox. |
| ASI06 Memory and Context Poisoning | Instruction files, skills and hook settings can be locked (`verfy lock files`); through ACS, memory writes holding instructions or secrets are refused and retrieved or recalled text written as instructions is removed (0.55.0). | Memory an agent keeps without ACS or a tool Verfy sees is not inspected. |
| ASI07 Insecure Inter-Agent Communication | Signed messages between agents (`verfy.a2a/1`, 0.53.0): sender, recipient, end and replay checked; hand-overs name the next agent's key, scopes and limits and can only narrow; two agents can both sign one action (`verfy.deal/1`). | Messages agents exchange without `Recorder.send_to` / `receive` are read as outside text only. |
| ASI08 Cascading Failures | `verfy stop` halts every agent on a machine, or a team's devices from Verfy Cloud; daily limits per kind of action. | No automatic detection of a failure spreading between agents. |
| ASI09 Human-Agent Trust Exploitation | Approvals can require a passkey (Face ID, a fingerprint, a security key) bound to the exact arguments, and two people; the proof is in the receipt. | The approver sees a hash of the arguments, not the arguments, so a person can still be misled about what they approve. |
| ASI10 Rogue Agents | Signed, chained receipts for every checked call; `verfy today`; the stop and the emergency-access window are recorded; disputes and attribution rules (`verfy claim`); `verfy coverage` finds Claude Code sessions whose calls never reached Verfy. | An agent acting outside Verfy's hooks is not stopped; outside Claude Code it is not even counted. |
