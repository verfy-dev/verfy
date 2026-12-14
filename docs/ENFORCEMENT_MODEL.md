# One enforcement model

Verfy acts on an AI agent in four steps. The steps are the same for a shell command, a file, a web page, the screen,
an MCP tool, a connection or a program the agent starts, and the same on Linux, macOS and Windows.

| Step | What happens | Where |
| --- | --- | --- |
| 1. Intercept | the action reaches Verfy before it runs | the agent's hook (each tool call: shell, files, browser, computer use), the MCP gateway (`verfy proxy`), the egress proxy (each connection), the watch (each program start) |
| 2. Decide | one engine, one set of rules: allow, ask or deny | `precheck.py`, and `verfy-engine.mjs` held to the same answers on every fixture and red-team case |
| 3. Hold | what cannot be decided before it runs is held by the operating system | `verfy run --isolate`, `scripts.contain`, `verfy proxy --contain`, an App Control policy on Windows |
| 4. Record | every decision is a signed receipt in a hash chain | `~/.verfy/ledger.jsonl`, `verfy verify`, Verfy Cloud |
| 5. Recover | the files a call would change are kept as they were | the file journal, `verfy undo` (0.68.0) |

Across the steps, Verfy follows where data came from: a sensitive file's contents may not leave (VFY-FLOW-001), and
text from a page, a search or an MCP server that reaches a command, a message, a payment or a network call asks, with
its provenance id (VFY-FLOW-002, `verfy taint`).

`verfy enforce status` shows each step on this computer and whether it is on; `verfy enforce report` shows, from the
receipts, every surface by the way it came in; `verfy completeness` names every tool call that never reached step 1.

## The same limits on every system

`verfy run --isolate -- COMMAND` asks each system's kernel for the same four limits:

| Limit | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Writes only in the project | Landlock | Seatbelt | AppContainer |
| Credential folders unreadable | Landlock (everything else granted) | Seatbelt | AppContainer (none of your folders at all) |
| Connections | TCP only to Verfy's proxy, which checks each host (Linux 6.7+); UDP closed by seccomp | only to Verfy's proxy, which checks each host | only to Verfy's proxy after an administrator's one-time `verfy enforce windows network-setup --yes` (0.65.0), else none |
| Programs from the temporary folders or Downloads (0.65.0) | refused before they start (Landlock) | refused before they start (Seatbelt) | refused before they start (no execute right on the container's temp) |
| Programs written during the run (0.66.0, macOS 0.67.0) | refused before they start (the watch) | refused before they start (Seatbelt allows only the programs that were there) | refused before they start (no execute right on new files) |
| Scripts written during the run, `--no-run-new` (0.67.0) | refused before they run (the watch) | stopped within about 50 ms | stopped within about 50 ms |
| Other programs it starts | checked before they run (seccomp user notification) | stopped within about 50 ms (the watch); before they run only with `--exec-allow` | stopped within about 50 ms (the watch); before they run only with an App Control policy an administrator deploys |

The differences that remain are the systems' own: macOS gives programs other than Apple's no way to check each
program start before it runs (Endpoint Security needs Apple's entitlement), and Windows none without a signed driver
or an administrator's App Control policy; a Windows AppContainer cannot reach a proxy on the same computer without an
administrator. `verfy enforce parity` prints this table from the code itself.

## Windows: App Control, step by step

```text
verfy enforce windows plan          # audit mode: Windows logs what it would refuse
verfy enforce windows deploy --yes  # administrator: CiTool --update-policy
verfy enforce windows events        # what it would have refused; keep working a while
verfy enforce windows promote       # the refusing version of the same policy
verfy enforce windows deploy --yes  # administrator
verfy enforce windows remove --yes  # administrator: take it out
```

A refusing policy that never ran in audit mode on the computer is not deployed (`--skip-audit` overrides), so a
person cannot lock themselves out of a program they need without seeing it in the events first.
