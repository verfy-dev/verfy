# Decisions: one meaning everywhere

Verfy decides `allow`, `ask` or `deny` for every action, and through ACS also `modify` and `defer`. The decision means
the same thing on every surface; what changes is only how each agent or protocol is told. The rule that holds
everywhere: **a decision is never weakened on the way.** An `ask` becomes `deny` where nobody can be asked, never
`allow`; an error becomes `deny`; a `modify` becomes `deny` for a client that cannot apply it.

| Decision | Meaning |
| --- | --- |
| `allow` | No rule objects; the action runs and a receipt is written. |
| `ask` | A person must approve this exact action first. Without an answer in time it is refused. |
| `deny` | The action does not run. The agent is told why (rule ids and a reason) and should not retry it as is. |
| `modify` | ACS only: the step runs with the changes Verfy names (text written as instructions removed, secrets masked). |
| `defer` | ACS only: the step waits for a person (human_approval) and is refused when the time runs out. |

## How each surface is told

| Surface | `allow` | `ask` | `deny` |
| --- | --- | --- | --- |
| Claude Code (PreToolUse) | no output | `permissionDecision: "ask"`: Claude Code asks the person | `permissionDecision: "deny"` with the reason |
| Gemini CLI (BeforeTool) | `{}` | `decision: "ask"`: Gemini asks the person | `decision: "deny"` with the reason |
| GitHub Copilot | no output | `permissionDecision: "ask"`; where nobody can answer (autopilot, cloud agent) Copilot denies | `permissionDecision: "deny"` |
| Cursor: terminal and MCP hooks | `permission: "allow"` | `permission: "ask"` | `permission: "deny"` |
| Cursor: read and preToolUse hooks | `permission: "allow"` | **deny**, saying Cursor cannot wait for a person there | `permission: "deny"` |
| Codex CLI | no output | **deny**, saying Codex would skip an ask and run the tool | deny |
| Devin | exit 0 | **deny** (exit 2), saying Devin cannot ask | `decision: "block"`, exit 2 |
| MCP gateway | the call goes to the server | the gateway's `on_ask` (a person, the team, or a refusal) | a JSON-RPC error with the reason; the server never sees the call |
| ACS Guardian | `allow` | `ask` with `ask_details`; `defer` with `--ask-as defer`; `deny` with `--ask-as deny` | `deny` with `reason_codes` |
| Recorder and adapters | returns | the recorder's `on_ask`; none set: refused | raises `ActionDenied`; the tool does not run |
| `verfy run --watch` (Linux) | the program starts | `--on-ask deny` (default) refuses, `--on-ask allow` lets it run and records it | the program is refused before it runs |

A hook that cannot be run, input that cannot be read, or a check that fails is a `deny` on every surface
(fail closed). `tests/test_release_058.py` checks the table for every hooked agent.
