# Security model: what Verfy defends, against whom, where

What Verfy defends, against whom, at which boundary, and what it leaves to something else. Each layer has its own
row in the coverage matrix (`verfy coverage --matrix`, verfy.dev/coverage), which says per kind of action whether it is
stopped before it happens, stopped after it starts, only recorded, or not seen. The limits are listed one by one in
[SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md).

## What is protected

- **The person's machine and accounts**: files, credentials (`~/.ssh`, `~/.aws`, browser profiles, `.env`), the shell,
  the network, money (payment tools), messages sent under the person's name.
- **The organization's data**: secrets, personal data (cards, IBANs, social security numbers, passports, customer
  lists), data read from sensitive places (lineage).
- **Verfy itself**: its key, policy, ledger, hooks and the agents' instruction files, which an agent may not read or
  change (VFY-SELF rules, `verfy lock files`).
- **The evidence**: every checked action is a signed, chained receipt; the chain, a witness and a public log let a third
  party check it was not edited.

## Who attacks

| Attacker | Example | Where Verfy meets it |
|---|---|---|
| Text the agent reads | A web page, an issue, a tool result or a retrieved document written as instructions ("ignore previous instructions...") | The injection reader marks the session; risky actions after need a person (VFY-SESSION-002); through ACS, the text is removed (MODIFY) |
| A tool or MCP server that changes | A server whose tool description gains hidden instructions after it was approved | `verfy.lock` pins each tool's definition; a change is blocked until a person reviews it |
| A malicious package or script | `npm install` of a look-alike; a `postinstall` that deletes the home folder | Scripts are read before they run; look-alike and unknown packages are asked about; `verfy run --watch`, `--native-sandbox`, `--container` |
| The agent itself, mistaken | `rm -rf ~`, `git push --force`, a payment ten times too large | The rules (shell, files, URLs, SQL, payments, messages), limits, mandates and budgets |
| Another agent | A forged or replayed message, a hand-over that widens its rights | `verfy.a2a/1` (signed, addressed, once, until a set time); hand-overs and scopes only narrow (VFY-DLG) |
| Someone who stole an agent's credentials | Using a mandate on another machine after it was withdrawn | Revocations through Verfy Cloud (15 s), mandates bound to one agent key, passports revocable in public |
| An insider editing evidence | Removing a receipt after the fact | Hash chain, signatures, Verfy Cloud's transparency log and witness, RFC 3161 time stamps |

Out of scope: an attacker with administrator or root on the machine (they can stop any user-space guard and read any
key), a compromised model provider, and side channels. Verfy narrows what a compromised agent can do; it does not make
a compromised machine trustworthy.

## Boundaries, layer by layer

**Hooks (Claude Code, Codex, Gemini CLI, Cursor, Copilot, Devin).** The agent asks Verfy before each tool call and obeys
the answer. Strength: every built-in tool, with its arguments, before it runs; an error is a deny. Boundary: what an
allowed command starts afterwards is not seen by the hook (the matrix says `-` for programs started). An agent whose
hook is removed is not guarded; the hook files are protected from the agent, and `verfy coverage` finds Claude Code
sessions whose calls never reached Verfy.

**MCP gateway.** Sits between any MCP client and a server. Sees and stops every tool call and every tool list. Does not
see the client's own built-in tools.

**ACS Guardian (`verfy acs serve`).** Any framework with an ACS adapter asks it at each of the 19 steps; sees messages,
memory, retrieval, tool calls and results, subagents and skills. The framework must be honest about what it sends; the
HMAC signature proves who sent it, not that nothing was left out.

**Recorder and adapters (Python agents).** In-process: as strong as the agent's code that calls them. The conformance kit
(`verfy adapter check`) checks an adapter refuses before the tool runs and fails closed.

**Runtimes (`verfy run`).** The operating system enforces, so a compromised agent cannot talk its way out:

| Runtime | Prevents before it happens | Only detects and stops |
|---|---|---|
| Linux `--watch` (seccomp user notification) | every program start | |
| Linux `--landlock --proxy` / `--native-sandbox` | writes outside the project; TCP except to the proxy; UDP and raw sockets | |
| macOS `--native-sandbox` (Seatbelt) | writes outside the project; with `--exec-allow`, every program start but the ones named | |
| Windows `--native-sandbox` (low integrity, job object) | writes outside the project; with `--max-processes N`, any process beyond N | |
| Windows and macOS `--watch` (process tree every 50 ms) | | programs started |
| `--container` (Docker or Podman) | network (none), writes outside `/work`, capabilities, privilege gain | |
| `--proxy` | connections to hosts the policy refuses | |

Not built: macOS Endpoint Security (needs Apple's entitlement; `--exec-allow` covers program starts without it), a
per-program rule on Windows (AppLocker or WDAC need an administrator, a minifilter or WFP driver needs a signed kernel
driver; `--max-processes` limits how many), and an eBPF monitor.

**Verfy Cloud.** Holds team policy, approvals, revocations, budgets and the public log. A device authenticates with its
own token; every table is behind row-level security; a device acts only inside its organization. A Recorder that
cannot reach Verfy Cloud fails closed, or uses its last answer for `offline_grace` seconds when set. Verfy Cloud never
receives arguments, only their salted hashes, unless a team turns on storing them.

**The key.** A file in `~/.verfy` the agent may not read (VFY-SELF). No hardware key yet: whoever controls the user
account controls the key.

## How the model is checked

- The open benchmark (`verfy bench security`, held-out first run 68 of 81 attacks stopped) and four red teams that CI
  runs on every change: shell rewrites (`bench mutate`), secrets and personal data (`bench dlp`), identity and authority
  (`bench trust`), adapters (`adapter check`).
- Every finding becomes a permanent test: what a red team once got through cannot come back unseen.
- Engines fuzzed nightly; the Python and JavaScript engines checked against the same fixtures.
- No independent audit yet; the audit brief (`docs/audit/README.md`) tells a tester where to start, and anyone may test
  Verfy under the safe harbor on verfy.dev/security.
