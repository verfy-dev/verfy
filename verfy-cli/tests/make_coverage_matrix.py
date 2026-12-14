"""Writes verfy-cli/src/verfy/data/coverage_matrix.json: what Verfy sees and stops, per agent, framework and runtime."""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src" / "verfy" / "data" / "coverage_matrix.json"

P, D, R, N = "prevent", "detect-stop", "record", "none"


def cell(level, how="", receipt=None, scope=None):
    return {"level": level, "receipt": (level != N) if receipt is None else receipt, **({"scope": scope} if scope else {}),
            **({"how": how} if how else {})}


HOOK_NET = "the URL or query a fetch or search tool gets is checked before it runs (cloud metadata, plain HTTP, keys in it); connections a program makes are not seen without `verfy run --proxy`"
HOOK_PROC = "programs an allowed command starts are not seen by the hook; add `verfy shell-watch on` (Claude Code), `verfy launch AGENT` (any agent) or `verfy run --watch`"
HOOK_A2A = "messages between agents are outside text, read by the injection reader only (signed messages need the Recorder)"


def hooked(id_, name, how_hook, *, browser="a browser driven through MCP (Playwright, Chrome and others) is checked as tool calls: buying, password and card fields, uploads, the page code it runs (cookies, stored tokens, hosts), and computer use (secrets typed, a command typed with Enter) (0.61.0)",
           delegation="a subagent's own tool calls go through the same hook; the hand-over itself carries no limits", tested=True, note="",
           delegation_level=P):
    return {"id": id_, "name": name, "group": "agent", "how": how_hook, "tested_in_ci": tested, **({"note": note} if note else {}), "actions": {
        "shell": cell(P, "every shell command, read the way the shell reads it, scripts it starts read first"),
        "file": cell(P, "every read and write the agent's file tools make"),
        "network": cell(P, HOOK_NET),
        "browser": cell(P, browser),
        "mcp": cell(P, "every MCP tool call, with its arguments"),
        "process": cell(N, HOOK_PROC),
        "payment": cell(P, "a payment tool (MCP or built in) is checked against the amount rules; AP2 and x402 mandates can be checked"),
        "delegation": cell(delegation_level, delegation),
        "a2a": cell(N, HOOK_A2A),
        "memory": cell(N, "agent memory and retrieval are not reported to hooks; a memory or RAG server reached through MCP is checked as MCP calls, and its results are read for instructions"),
    }}


def framework(id_, name, how, tested):
    t = "when it is one of the agent's tools: the call and its arguments are checked before the function runs; what the function does inside is not seen"
    return {"id": id_, "name": name, "group": "framework", "how": how, "tested_in_ci": tested, "actions": {
        "shell": cell(P, t, scope="tool"), "file": cell(P, t, scope="tool"), "network": cell(P, t, scope="tool"),
        "browser": cell(P, t, scope="tool"), "mcp": cell(P, t, scope="tool"),
        "process": cell(N, "programs a tool function starts are not seen; run the agent under `verfy run --watch` for that"),
        "payment": cell(P, "amount rules, lifetime limits and task mandates with merchants, currency and a budget shared in Verfy Cloud"),
        "delegation": cell(P, "signed hand-overs (`Recorder.delegate`): the agent it hands work to may only do less (VFY-DLG-001)"),
        "a2a": cell(P, "signed messages (`Recorder.send_to` / `receive`): sender, recipient, end and replay checked; instructions in the body need a person after"),
        "memory": cell(P, t, scope="tool"),
    }}


def runtime(id_, name, how, acts, tested=True, note=""):
    base = {a: cell(N, "") for a in ("shell", "file", "network", "browser", "mcp", "process", "payment", "delegation", "a2a", "memory")}
    base.update(acts)
    for a, c in base.items():
        if c["level"] == N and not c.get("how"):
            c["how"] = "not limited by this layer"
    return {"id": id_, "name": name, "group": "runtime", "how": how, "tested_in_ci": tested, **({"note": note} if note else {}), "actions": base}


rows = [
    hooked("claude-code", "Claude Code", "PreToolUse hook on every tool (`verfy install`), PostToolUse reads results",
           delegation="each subagent's tool calls go through the same hook; the Task call itself carries no limits"),
    hooked("codex", "Codex CLI", "PreToolUse hook in ~/.codex/hooks.json (Codex runs it once the person trusts it in /hooks)"),
    hooked("gemini", "Gemini CLI", "BeforeTool hook on every tool in ~/.gemini/settings.json"),
    hooked("cursor", "Cursor", "beforeShellExecution, beforeMCPExecution, beforeReadFile and preToolUse hooks",
           browser="Cursor's built-in browser is not reported to hooks; a browser through MCP is checked as MCP tool calls"),
    hooked("copilot", "GitHub Copilot (CLI and VS Code agent)", "preToolUse hook file (~/.copilot/hooks or .github/hooks)",
           note="Copilot names MCP tools its own way, so `tools.deny` rules with a server name do not match there"),
    hooked("devin", "Devin Desktop", "pre_run_command, pre_read_code, pre_write_code and pre_mcp_tool_use hooks",
           delegation="Devin's own hand-overs are not reported to hooks", delegation_level=N),
    {"id": "mcp-gateway", "name": "Any MCP client, through the Verfy gateway", "group": "agent", "how": "`verfy gateway` in front of each MCP server",
     "tested_in_ci": True, "actions": {
        "shell": cell(N, "only MCP tools pass the gateway"), "file": cell(N, "only MCP tools pass the gateway"),
        "network": cell(P, "URLs in a tool's arguments"), "browser": cell(P, "a browser MCP server's tool calls"),
        "mcp": cell(P, "every tool call and every tool list (a tool that changes in secret is stopped)"),
        "process": cell(D, "with `verfy proxy --watch` (`verfy setup --watch-servers`, 0.61.0) every program a local server starts is checked: before it runs on Linux, stopped within about 50 ms on Windows and macOS; with `--contain` (0.62.0) the server's own writes are held to the project and its connections go through Verfy's proxy (held by the kernel on Linux 6.7+ and macOS)"), "payment": cell(P, "payment tools and their amounts"),
        "delegation": cell(N, "not seen"), "a2a": cell(R, "an A2A call made as an MCP tool is recorded and checked like any tool"),
        "memory": cell(P, "a memory server's tool calls; their results are read for instructions and secrets")}},
    {"id": "acs", "name": "Any framework with an OWASP ACS adapter (`verfy acs serve`)", "group": "agent",
     "how": "an ACS Guardian: every steps/* hook judged, chained and signed (0.55.0)", "tested_in_ci": True, "actions": {
        "shell": cell(P, "toolCallRequest and its raw_command, through the same guard as the hooks"),
        "file": cell(P, "toolCallRequest arguments"),
        "network": cell(P, "toolCallRequest arguments, with data lineage: data read from a sensitive place may not be sent out"),
        "browser": cell(P, "browser tools as toolCallRequest"),
        "mcp": cell(P, "protocols/MCP/tools/call and toolCallRequest"),
        "process": cell(N, "programs a tool starts are not reported by ACS; run the agent under `verfy run --watch`"),
        "payment": cell(P, "payment tools against the amount rules"),
        "delegation": cell(P, "subagentStart: refused while stopped; the child inherits the parent's marks"),
        "a2a": cell(P, "agentTrigger a2a_inbound marks the session; instructions in what comes in need a person after"),
        "memory": cell(P, "memoryStore refuses instructions and secrets, and long-lived memory from a session that read instructions; knowledgeRetrieval and memoryContextRetrieval remove instructions (MODIFY)"),
    }},
    framework("langgraph", "LangGraph / LangChain", "callback handler: `on_tool_start` (verfy.integrations.langchain)", True),
    framework("llamaindex", "LlamaIndex", "tool wrapper (verfy.integrations.llamaindex)", True),
    framework("crewai", "CrewAI", "tool-call hooks (verfy.integrations.crewai)", False),
    framework("openai-agents", "OpenAI Agents SDK", "run hooks: `on_tool_start` (verfy.integrations.openai_agents)", False),
    framework("autogen", "AutoGen", "tool wrapper (verfy.integrations.autogen)", True),
    framework("semantic-kernel", "Semantic Kernel", "function invocation filter (verfy.integrations.semantic_kernel)", True),
    framework("agent-framework", "Microsoft Agent Framework", "function middleware (verfy.integrations.agent_framework)", True),
    framework("google-adk", "Google Agent Development Kit", "plugin or agent callbacks (verfy.integrations.google_adk, 0.58.0)", True),
    framework("pydantic-ai", "PydanticAI", "a toolset wrapping any toolset (verfy.integrations.pydantic_ai, 0.58.0)", True),
    framework("python", "Any other Python agent", "`@rec.track` on each tool function, or `rec.guard` before it", True),
    runtime("run-watch-linux", "`verfy run --watch` on Linux", "seccomp user notification: each program start is checked before it runs", {
        "shell": cell(P, "every program the command starts, at any depth"), "process": cell(P, "each execve waits for Verfy's answer")}),
    runtime("launch-linux", "`verfy launch AGENT` on Linux (any agent)", "the whole agent under `verfy run --watch` (0.60.0)", {
        "shell": cell(P, "every program the agent or anything it started runs, checked before it runs (seccomp)"),
        "process": cell(P, "each program start, at any depth, waits for the policy")}),
    runtime("launch-windows-macos", "`verfy launch AGENT` on Windows and macOS (any agent)", "the whole agent under `verfy run --watch` (0.60.0)", {
        "shell": cell(D, "every program the agent or anything it started runs, stopped within about 50 ms when refused"),
        "process": cell(D, "seen within about 50 ms and stopped; a program that ends sooner can finish")}),
    runtime("run-watch-windows-macos", "`verfy run --watch` on Windows and macOS", "reads the command's process tree every 50 ms (0.52.0)", {
        "shell": cell(D, "a refused program is stopped after it has started"), "process": cell(D, "seen within about 50 ms and stopped; it may already have done something")}),
    runtime("sandbox-linux", "`verfy run --native-sandbox` / `--landlock --proxy` on Linux", "Landlock and seccomp from the kernel", {
        "file": cell(P, "writes outside the project refused by the kernel"), "network": cell(P, "TCP only to Verfy's proxy, which checks each host; UDP and raw sockets closed"),
        "process": cell(P, "with --watch")}, ),
    runtime("sandbox-windows", "`verfy run --native-sandbox` on Windows", "low integrity in a job object (0.44.0)", {
        "file": cell(P, "writes outside the project and a temporary folder refused by Windows"), "network": cell(P, "with --proxy: through the proxy, host by host"),
        "process": cell(P, "with --max-processes N (0.57.0): Windows refuses to create more than N processes; 1 lets the command start no program. It limits how many, not which")}),
    runtime("isolate", "`verfy run --isolate` (Linux, macOS, Windows)", "each system's own kernel, the same four limits (0.64.0)", {
        "file": cell(P, "writes only in the project and the credential folders unreadable: Landlock, Seatbelt, AppContainer"),
        "network": cell(P, "only through Verfy's proxy, held by the kernel (Linux 6.7+, macOS); none on Windows"),
        "process": cell(P, "every program it starts checked: before it runs on Linux, within about 50 ms on macOS and Windows")}),
    runtime("appcontainer-windows", "`verfy run --appcontainer` on Windows", "an AppContainer in a job object (0.63.0), no administrator", {
        "file": cell(P, "writes outside the project refused by the kernel, and reading the user's own folders (home, .ssh, other projects) too"),
        "network": cell(P, "every connection refused by Windows' filtering platform, to this computer as well; --allow-net opens all of it, not host by host"),
        "process": cell(P, "everything it starts stays in the container and the job; under `verfy run --watch` each program is checked within about 50 ms")}),
    runtime("app-control-windows", "`verfy enforce windows` (an App Control policy)", "Windows code integrity, deployed by an administrator (0.63.0)", {
        "process": cell(P, "the programs the policy denies (by the name in the program itself, or by folder) are refused by the kernel before they run, whoever starts them; audit mode only logs")}),
    runtime("sandbox-macos", "`verfy run --native-sandbox` on macOS", "Seatbelt (0.53.0)", {
        "file": cell(P, "writes outside the project and the temporary folders refused by the kernel"),
        "shell": cell(P, "with --exec-allow (0.57.0): only the command and the programs named may start, at any depth"),
        "process": cell(P, "with --exec-allow (0.57.0): the kernel refuses to start any other program, before it runs")}),
    runtime("container", "`verfy run --container`", "a throwaway Docker or Podman container (0.56.0)", {
        "file": cell(P, "the root file system is read-only; the project at /work is the only place it writes"),
        "network": cell(P, "no network at all (--network none) unless --container-network bridge"),
        "process": cell(N, "programs are not checked one by one; all of them stay inside the container, with no capabilities; --max-processes caps how many")}),
    runtime("proxy", "`verfy run --proxy`", "an HTTP(S) proxy that checks each host and port", {
        "network": cell(P, "host and port of every connection; HTTPS passes as a tunnel, so paths and bodies are not read")}),
]

ACTIONS = ["shell", "file", "network", "browser", "mcp", "process", "payment", "delegation", "a2a", "memory"]
for r in rows:
    assert list(r["actions"]) == ACTIONS or set(r["actions"]) == set(ACTIONS), r["id"]
    r["actions"] = {a: r["actions"][a] for a in ACTIONS}

doc = {
    "v": "verfy.coverage/1",
    "note": "What Verfy sees and stops, per agent, framework and runtime. prevent: checked before it happens and refused when the policy says so; "
            "detect-stop: seen after it starts and stopped; record: a receipt only; none: not seen. Generated by tests/make_coverage_matrix.py.",
    "actions": ACTIONS,
    "levels": ["prevent", "detect-stop", "record", "none"],
    "rows": rows,
}
OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", "utf-8", newline="\n")
print(len(rows), "rows")
