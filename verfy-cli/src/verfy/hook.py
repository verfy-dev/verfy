"""Claude Code hook adapter: ``verfy hook pre-tool-use``.

Claude Code runs the hook before every tool call and sends the call as JSON on
stdin. Verfy maps it to an action, runs the same deterministic pre-check the
gateway uses, writes a signed receipt and answers:

* deny  -> ``permissionDecision: deny`` with the rule and the reason
* ask   -> ``permissionDecision: ask`` so the person decides
* allow -> no output, so Claude Code's own permission rules still apply

Verfy never answers "allow" itself and never fails open: a broken policy, a
locked ledger or any internal error becomes ``fail_mode`` (``ask`` by default,
``deny`` if the policy says so). The hook makes no network calls; team sync
runs as a separate command.

``verfy hook cursor`` does the same for Cursor's terminal, MCP and file read
hooks, and for every other tool through preToolUse (file writes and deletes).
Cursor counts no output as a failure, so there Verfy does answer "allow", and a
file read or a preToolUse call cannot wait for a person, so "ask" becomes
"deny". Web search and fetch are not covered: Cursor's hooks do not expose them.

``verfy hook codex``, ``verfy hook gemini``, ``verfy hook copilot``, ``verfy hook devin``
and ``verfy hook windsurf`` (Windsurf releases before the rename to Devin Desktop) do the
same for Codex CLI, Gemini CLI, GitHub Copilot (the CLI and VS Code), Devin Desktop and
Devin CLI, and old Windsurf. Copilot asks the person where it can; Codex, Devin and
Windsurf cannot wait for a person from a hook, so there "ask" becomes a block that tells
the agent to ask the user. What an adapter cannot read is blocked.

Reference: https://code.claude.com/docs/en/hooks, https://cursor.com/docs/agent/hooks,
https://developers.openai.com/codex/hooks, https://geminicli.com/docs/hooks/,
https://docs.github.com/en/copilot/reference/hooks-configuration, https://docs.windsurf.com/windsurf/cascade/hooks
"""

from __future__ import annotations

import functools
import json
import os
import re
import shlex
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, IO

from . import adaptive, scripts, sessions
from .policy import load_policy
from ._util import redact_output, scan_secrets
from .precheck import check

PRE_TOOL_COMMAND = "verfy hook pre-tool-use"
POST_TOOL_COMMAND = "verfy hook post-tool-use"
CURSOR_COMMAND = "verfy hook cursor"
CURSOR_EVENTS = ("beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse", "beforeSubmitPrompt", "postToolUse")
# hooks.json entry per event: the hooks that decide fail closed; the prompt guard and the output filter must not stop
# Cursor when they cannot run. preToolUse leaves Shell, Read and MCP calls to their own hooks, which already check them.
CURSOR_ENTRY = {
    "preToolUse": {"failClosed": True},  # no matcher: side_answer skips Shell, Read and MCP, which other hooks check
    "beforeSubmitPrompt": {"failClosed": False},
    "postToolUse": {"failClosed": False, "matcher": "^MCP"},
}
PROMPT_COMMAND = "verfy hook prompt"
MAX_STDIN = 4 * 1024 * 1024


def action_from_payload(payload: dict[str, Any]) -> dict:
    """Turn a Claude Code PreToolUse payload into a Verfy action."""
    tool = str(payload.get("tool_name") or "")
    data = payload.get("tool_input")
    if not isinstance(data, dict):
        data = {"input": data}
    if tool.startswith("mcp__"):
        # mcp__<server>__<tool>; server names may themselves contain "__"
        rest = tool[len("mcp__"):]
        server, _, name = rest.rpartition("__")
        return {"server": server or rest, "tool": name or rest, "arguments": data}
    if tool in ("Bash", "PowerShell"):
        return {"server": "claude-code", "tool": tool, "arguments": {"command": str(data.get("command") or "")}}
    if tool in ("Write", "Edit", "MultiEdit"):
        content = data.get("content")
        if tool == "Edit":
            content = data.get("new_string")
        if tool == "MultiEdit":
            content = "\n".join(str(e.get("new_string") or "") for e in data.get("edits") or [] if isinstance(e, dict))
        return {"server": "claude-code", "tool": "write_file", "arguments": {"file_path": str(data.get("file_path") or ""), "content": str(content or "")}}
    if tool == "NotebookEdit":
        return {"server": "claude-code", "tool": "write_file", "arguments": {"file_path": str(data.get("notebook_path") or ""), "content": str(data.get("new_source") or "")}}
    if tool == "Read":
        return {"server": "claude-code", "tool": "read_file", "arguments": {"file_path": str(data.get("file_path") or "")}}
    if tool == "NotebookRead":
        return {"server": "claude-code", "tool": "read_file", "arguments": {"file_path": str(data.get("notebook_path") or "")}}
    if tool == "WebFetch":
        return {"server": "claude-code", "tool": "fetch_url", "arguments": {"url": str(data.get("url") or "")}}
    if tool == "Glob" and not data.get("path"):
        data = {**data, "path": data.get("pattern")}  # an absolute pattern lists that folder
    return {"server": "claude-code", "tool": tool or "unknown", "arguments": data}


def cursor_action(payload: dict[str, Any]) -> dict:
    """Turn a Cursor hook payload into a Verfy action. What it cannot read raises, so it is never allowed by default."""
    event = payload.get("hook_event_name")
    if event == "beforeShellExecution":
        command = payload.get("command")
        if not isinstance(command, str) or not command:
            raise ValueError("no command in the hook input")
        action = {"server": "cursor", "tool": "Shell", "arguments": {"command": command}}
        if os.name == "nt":  # Cursor's terminal on Windows is PowerShell unless set otherwise; read it both ways (0.44.0)
            action["shell"] = "powershell"
        return action
    if event == "beforeMCPExecution":
        server, tool = payload.get("mcp_server_name"), payload.get("tool_name")
        if not (isinstance(server, str) and server and isinstance(tool, str) and tool):
            raise ValueError("no server or tool name in the hook input")
        data = payload.get("tool_input")
        if isinstance(data, str):
            data = json.loads(data or "{}")
        return {"server": server, "tool": tool, "arguments": data if isinstance(data, dict) else {"input": data}}
    if event == "beforeReadFile":
        path = payload.get("file_path")
        if not isinstance(path, str) or not path:
            raise ValueError("no file path in the hook input")
        # files and rules attached to the read go to the model too, so each is checked like the file itself
        more = [a.get("file_path") for a in payload.get("attachments") or [] if isinstance(a, dict)]
        paths = list(dict.fromkeys([path, *[p for p in more if isinstance(p, str) and p]]))
        actions = [{"server": "cursor", "tool": "read_file", "arguments": {"file_path": p}} for p in paths]
        return actions[0] if len(actions) == 1 else actions  # type: ignore[return-value]
    if event == "preToolUse":
        data = payload.get("tool_input")
        if isinstance(data, str):
            data = json.loads(data or "{}")
        return tool_action("cursor", str(payload.get("tool_name") or ""), data)  # type: ignore[return-value]
    raise ValueError(f"Verfy does not handle the Cursor event {event!r}")


def cursor_payload(payload: Any) -> dict:
    """The fields `run_pre_tool_use` reads, from what Cursor sends."""
    if not isinstance(payload, dict):
        raise ValueError("hook input must be a JSON object")
    roots = payload.get("workspace_roots")
    return {**payload, "cwd": payload.get("cwd") or (roots[0] if isinstance(roots, list) and roots else None), "session_id": payload.get("conversation_id")}


def cursor_answer(out: dict | None, event: Any) -> dict:
    """Cursor's answer from Verfy's. Only the terminal and MCP hooks can ask a person, and the read hook takes one message."""
    if out is None:
        return {"permission": "allow"}
    verdict = out["hookSpecificOutput"]["permissionDecision"]
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    if event in ("beforeShellExecution", "beforeMCPExecution"):
        return {"permission": verdict, "user_message": reason, "agent_message": reason}
    if verdict == "ask":
        reason = "Cursor cannot wait for a person here, so this was blocked. " + reason
    if event == "preToolUse":
        return {"permission": "deny", "user_message": reason, "agent_message": reason}
    return {"permission": "deny", "user_message": reason}


# ------------------------------------------------- Codex, Gemini, Copilot, Windsurf

# tool names after lower-casing and dropping "_", "-" and spaces
SHELL_TOOLS = {"bash", "exec", "powershell", "shell", "shellcommand", "execcommand", "localshell", "unifiedexec", "runshellcommand",
               "runinterminal", "runcommand", "terminal", "containerexec", "execute", "launchprocess",
               # 0.83.0: Kiro and Amazon Q Developer CLI (execute_bash, execute_pwsh), Cline (execute_command)
               "executebash", "executepwsh", "executecommand"}
READ_TOOLS = {"view", "read", "readfile", "notebookread", "fsread"}
WRITE_TOOLS = {"create", "createfile", "write", "writefile", "edit", "editfile", "multiedit", "replace", "strreplace",
               "replacestringinfile", "multireplacestringinfile", "inserteditintofile", "notebookedit", "savefile",
               "fswrite", "fsappend", "writetofile", "replaceinfile"}
FETCH_TOOLS = {"webfetch", "fetch", "fetchurl", "fetchwebpage"}
# text typed into a shell session that is already running: checked as a command of its own
SHELL_INPUT_TOOLS = {"writestdin", "writetoprocess", "writebash", "sendinput", "writeinput", "sendkeys"}
INPUT_KEYS = ("chars", "input", "text", "data", "keys", "command")
DELETE_TOOLS = {"delete", "deletefile", "remove", "removefile", "rm", "deletefiles", "removefiles"}
# 0.83.0: a tool that calls an MCP tool on the agent's behalf (Devin's mcp_call_tool): what it calls is checked, not the wrapper
MCP_CALL_TOOLS = {"mcpcalltool", "callmcptool", "usemcptool", "mcptool", "callmcp"}
PATH_KEYS = ("file_path", "filePath", "path", "absolute_path", "notebook_path", "target_file", "file")
CONTENT_KEYS = ("content", "contents", "file_text", "fileText", "file_content", "fileContent", "new_content", "newContent",
                "new_string", "newString", "new_str", "newStr", "new_source", "code", "text")
NO_ASK = ("{agent} cannot wait for a person from a hook, so Verfy blocked this. Ask the user first; "
          "if they agree, they can run it themselves or allow it in the Verfy policy. ")


def _key(name: str) -> str:
    return re.sub(r"[\W_]", "", name.lower())


def _first(data: dict, keys: tuple[str, ...]) -> str:
    for k in keys:
        if isinstance(data.get(k), str) and data[k]:
            return data[k]
    return ""


def _command(data: dict) -> str:
    cmd = data.get("command", data.get("cmd"))
    if isinstance(cmd, list) and all(isinstance(c, str) for c in cmd):
        if len(cmd) >= 3:
            shell = Path(cmd[0].replace("\\", "/")).name.lower().removesuffix(".exe")
            flag = cmd[1].lower()
            # PowerShell and cmd.exe join every argument after -Command or /c into the command they run
            if shell in ("powershell", "pwsh", "cmd") and flag in ("-command", "-c", "/c", "/k", "-commandwithargs"):
                return " ".join(cmd[2:])
            # ["bash", "-lc", "rm -rf ~"]: the script; any later arguments are only $0, $1, ...
            if flag in ("-c", "-lc"):
                return cmd[2]
        return shlex.join(cmd)
    return cmd if isinstance(cmd, str) else ""


def _powershell_array(data: dict) -> bool:
    """``["powershell.exe", "-Command", "..."]``: the text after it is PowerShell."""
    cmd = data.get("command", data.get("cmd"))
    return isinstance(cmd, list) and bool(cmd) and isinstance(cmd[0], str) and \
        Path(cmd[0].replace("\\", "/")).name.lower().removesuffix(".exe") in ("powershell", "pwsh")


def _write(server: str, path: str, content: str) -> dict:
    return {"server": server, "tool": "write_file", "arguments": {"file_path": path, "content": content}}


def _writes(server: str, data: dict) -> list[dict]:
    """One write per file an edit tool changes. Raises when no file is named, so it is not allowed by default."""
    items = data.get("replacements") if isinstance(data.get("replacements"), list) else [data]
    out = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("an edit without a file")
        path = _first(item, PATH_KEYS) or _first(data, PATH_KEYS)
        if not path:
            raise ValueError("no file path in the edit")
        edits = item.get("edits")
        if isinstance(edits, list):
            content = "\n".join(_first(e, CONTENT_KEYS) for e in edits if isinstance(e, dict))
        else:
            content = _first(item, CONTENT_KEYS)
        out.append(_write(server, path, content))
    return out


def _patch_text(data: Any) -> str:
    if isinstance(data, str):
        return data
    for k in ("patch", "input", "command"):
        v = data.get(k)
        if isinstance(v, list):
            v = next((x for x in v if isinstance(x, str) and "*** " in x), None)
        if isinstance(v, str) and "*** " in v:
            return v
    return ""


def patch_actions(server: str, text: str) -> list[dict]:
    """The files an apply_patch body adds, changes, moves or deletes, each as a write with the lines it adds."""
    out: list[dict] = []
    path, added = None, []

    def flush():
        if path is not None:
            out.append(_write(server, path, "\n".join(added)))

    for line in text.splitlines():
        m = re.match(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$", line)
        if m:
            flush()
            path, added = m.group(2), []
            continue
        m = re.match(r"^\*\*\* Move to: (.+?)\s*$", line)
        if m and path is not None:
            flush()
            path, added = m.group(1), []
            continue
        if path is not None and line.startswith("+"):
            added.append(line[1:])
    flush()
    if not out:
        raise ValueError("no file in the patch")
    return out


def _urls(data: dict) -> list[str]:
    found = [u for k in ("url", "urls") for u in ([data.get(k)] if isinstance(data.get(k), str) else data.get(k) or []) if isinstance(u, str)]
    if not found and isinstance(data.get("prompt"), str):
        found = re.findall(r"https?://[^\s\"'<>)\]]+", data["prompt"])
    return found


def tool_action(server: str, name: str, data: Any) -> dict | list[dict]:
    """A tool call from Codex, Gemini or Copilot as one or more Verfy actions. Known tools whose input it cannot read raise."""
    if not name:
        raise ValueError("no tool name in the hook input")
    if not isinstance(data, dict):
        data = {"input": data}
    if name.startswith("mcp__"):
        server_, _, tool = name[len("mcp__"):].rpartition("__")
        return {"server": server_ or name, "tool": tool or name, "arguments": data}
    key = _key(name)
    if key in MCP_CALL_TOOLS:
        srv = next((data[k] for k in ("server_name", "serverName", "server", "mcp_server") if isinstance(data.get(k), str) and data[k]), None)
        tool = next((data[k] for k in ("tool_name", "toolName", "tool", "name") if isinstance(data.get(k), str) and data[k]), None)
        inner = next((data[k] for k in ("arguments", "args", "input", "params", "tool_input") if k in data), {})
        if isinstance(inner, str):
            try:
                inner = json.loads(inner or "{}")
            except ValueError:
                inner = {"input": inner}
        if not srv or not tool:
            raise ValueError(f"no server or tool name in the {name} call")
        return {"server": srv, "tool": tool, "arguments": inner if isinstance(inner, dict) else {"input": inner}}
    if key == "patch":
        key = "applypatch"  # opencode's patch tool
    if key == "strreplaceeditor":
        key = "view" if data.get("command") == "view" else "edit"
    if key in SHELL_TOOLS:
        cmd = _command(data)
        if not cmd:
            raise ValueError(f"no command in the {name} call")
        action = {"server": server, "tool": "Shell", "arguments": {"command": cmd}}
        if key in ("powershell", "executepwsh") or _powershell_array(data):
            action["shell"] = "powershell"  # also read as PowerShell (0.44.0)
        return action
    if key in SHELL_INPUT_TOOLS:
        typed = _first(data, INPUT_KEYS)
        if not typed and not any(k in data for k in INPUT_KEYS):
            raise ValueError(f"no input in the {name} call")
        if not typed.strip():
            return {"server": server, "tool": name, "arguments": {"input": typed}}  # Enter, an empty line
        return {"server": server, "tool": "Shell", "arguments": {"command": typed}}
    if key in DELETE_TOOLS:
        path = _first(data, PATH_KEYS)
        if not path:
            raise ValueError(f"no file path in the {name} call")
        return {"server": server, "tool": "delete_file", "arguments": {"path": path}}
    if key in READ_TOOLS:
        path = _first(data, PATH_KEYS)
        if not path:
            raise ValueError(f"no file path in the {name} call")
        return {"server": server, "tool": "read_file", "arguments": {"file_path": path}}
    if key in WRITE_TOOLS:
        return _writes(server, data)
    if key == "applypatch":
        return patch_actions(server, _patch_text(data))
    if key == "readmanyfiles":
        paths = [p for k in ("paths", "include") for p in data.get(k) or [] if isinstance(p, str)]
        if not paths:
            raise ValueError("no file in the read_many_files call")
        return [{"server": server, "tool": "read_file", "arguments": {"file_path": p}} for p in paths]
    if key in FETCH_TOOLS:
        urls = _urls(data)
        if urls:
            return [{"server": server, "tool": "fetch_url", "arguments": {"url": u}} for u in urls]
    return {"server": server, "tool": name, "arguments": data}


def codex_action(payload: dict) -> dict | list[dict]:
    """Codex sends Claude Code's PreToolUse shape; apply_patch carries the whole patch."""
    return tool_action("codex", str(payload.get("tool_name") or ""), payload.get("tool_input"))


def gemini_action(payload: dict) -> dict | list[dict]:
    """Gemini CLI's BeforeTool. An MCP tool comes as mcp_<server>_<tool>, with the server in mcp_context."""
    name = str(payload.get("tool_name") or "")
    data = payload.get("tool_input")
    ctx = payload.get("mcp_context") if isinstance(payload.get("mcp_context"), dict) else {}
    server = ctx.get("server_name") or ctx.get("serverName")
    if isinstance(server, str) and server:
        tool = ctx.get("tool_name") or ctx.get("toolName") or name.removeprefix(f"mcp_{server}_")
        return {"server": server, "tool": str(tool), "arguments": data if isinstance(data, dict) else {"input": data}}
    if name.startswith("mcp_") and not name.startswith("mcp__"):
        # mcp_<server>_<tool>, and either may hold "_": without mcp_context each way to split it is checked, so a rule for
        # the right server always gets its say
        parts = name[len("mcp_"):].split("_")
        args = data if isinstance(data, dict) else {"input": data}
        splits = [("_".join(parts[:i]), "_".join(parts[i:])) for i in range(1, len(parts))] or [(parts[0], parts[0])]
        return [{"server": srv, "tool": tool, "arguments": args} for srv, tool in splits[:6]]
    return tool_action("gemini", name, data)


COPILOT_TOOLS = {"bash", "powershell", "view", "edit", "create", "strreplaceeditor", "writebash", "readbash", "stopbash", "listbash",
                 "glob", "grep", "webfetch", "task", "reportintent", "think", "fetch", "readpowershell", "writepowershell", "stoppowershell"}


def _copilot_servers() -> list[str]:
    """The MCP servers Copilot is set up with (~/.copilot/mcp-config.json, .vscode/mcp.json), longest first."""
    names: set[str] = set()
    for p in (Path.home() / ".copilot" / "mcp-config.json", Path(".vscode") / "mcp.json"):
        try:
            data = json.loads(p.read_text("utf-8-sig"))
        except (OSError, ValueError):
            continue
        for key in ("mcpServers", "servers"):
            if isinstance(data.get(key), dict):
                names.update(str(k) for k in data[key])
    return sorted(names, key=len, reverse=True)


def copilot_action(payload: dict) -> dict | list[dict]:
    """Copilot CLI sends toolName and toolArgs (a JSON string); VS Code sends Claude Code's tool_name and tool_input.
    0.83.0: an MCP tool is named <server>-<tool> (box-read_text); it is split into its server and tool, so a policy's
    rules for box/* apply (an outside re-test found they did not)."""
    name = str(payload.get("toolName") or payload.get("tool_name") or "")
    data = payload["toolArgs"] if "toolArgs" in payload else payload.get("tool_input")
    if isinstance(data, str):
        data = json.loads(data or "{}")
    if "-" in name and _key(name) not in COPILOT_TOOLS and not name.startswith("mcp__"):
        args = data if isinstance(data, dict) else {"input": data}
        for srv in _copilot_servers():
            if name.startswith(srv + "-") and len(name) > len(srv) + 1:
                return {"server": srv, "tool": name[len(srv) + 1:], "arguments": args}
        parts = name.split("-")
        splits = [("-".join(parts[:i]), "-".join(parts[i:])) for i in range(1, len(parts))]
        return [{"server": s, "tool": t, "arguments": args} for s, t in splits[:6]]
    return tool_action("copilot", name, data)


def windsurf_action(payload: dict) -> dict | list[dict]:
    """Windsurf's pre-hooks. Only the four it documents are read; anything else raises and is blocked."""
    event = payload.get("agent_action_name")
    info = payload.get("tool_info")
    if not isinstance(info, dict):
        raise ValueError("no tool_info in the hook input")
    if event == "pre_run_command":
        cmd = info.get("command_line")
        if not isinstance(cmd, str) or not cmd:
            raise ValueError("no command in the hook input")
        return {"server": "windsurf", "tool": "Shell", "arguments": {"command": cmd}}
    if event in ("pre_read_code", "pre_write_code"):
        path = info.get("file_path")
        if not isinstance(path, str) or not path:
            raise ValueError("no file path in the hook input")
        if event == "pre_read_code":
            return {"server": "windsurf", "tool": "read_file", "arguments": {"file_path": path}}
        edits = info.get("edits") if isinstance(info.get("edits"), list) else []
        return _write("windsurf", path, "\n".join(str(e.get("new_string") or "") for e in edits if isinstance(e, dict)))
    if event == "pre_mcp_tool_use":
        server, tool = info.get("mcp_server_name"), info.get("mcp_tool_name")
        if not (isinstance(server, str) and server and isinstance(tool, str) and tool):
            raise ValueError("no server or tool name in the hook input")
        data = info.get("mcp_tool_arguments")
        if isinstance(data, str):
            data = json.loads(data or "{}")
        return {"server": server, "tool": tool, "arguments": data if isinstance(data, dict) else {"input": data}}
    raise ValueError(f"Verfy does not handle the Windsurf hook {event!r}")


def _payload(payload: Any) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("hook input must be a JSON object")
    return payload


def copilot_payload(payload: Any) -> dict:
    payload = _payload(payload)
    return {**payload, "session_id": payload.get("session_id") or payload.get("sessionId")}


def windsurf_payload(payload: Any) -> dict:
    payload = _payload(payload)
    info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
    return {**payload, "cwd": info.get("cwd") or payload.get("cwd"), "session_id": payload.get("trajectory_id")}


def _decision(out: dict) -> tuple[str, str]:
    h = out["hookSpecificOutput"]
    return h["permissionDecision"], h["permissionDecisionReason"]


def codex_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """Codex acts only on deny; it skips an ask and runs the tool, so an ask is sent as a deny."""
    if out is None:
        return None, None, 0
    verdict, reason = _decision(out)
    return _output("deny", (NO_ASK.format(agent="Codex") if verdict == "ask" else "") + reason), None, 0


def gemini_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    if out is None:
        return {}, None, 0
    verdict, reason = _decision(out)
    # 0.83.0: Gemini CLI ran an "ask" without asking under --yolo, headless, and for an MCP server marked trust: true (an
    # outside re-test), so an ask is sent as a deny, with the reason saying a person has to run it
    if verdict == "ask":
        verdict, reason = "deny", NO_ASK.format(agent="Gemini CLI") + reason
    return {"decision": verdict, "reason": reason, "systemMessage": reason}, None, 0


def copilot_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """One top-level JSON object, which Copilot CLI and VS Code's Copilot runtime both read. "ask" is sent as it is:
    an interactive session asks the person, and where nobody can answer (autopilot, the cloud agent) Copilot
    treats it as deny. A hook that exits non-zero also denies the call (GitHub's hooks reference)."""
    if out is None:
        return None, None, 0
    verdict, reason = _decision(out)
    return {"permissionDecision": verdict, "permissionDecisionReason": reason}, None, 0


def windsurf_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """Windsurf blocks on exit code 2 and shows stderr."""
    if out is None:
        return None, None, 0
    verdict, reason = _decision(out)
    return None, (NO_ASK.format(agent="Windsurf") if verdict == "ask" else "") + reason, 2


# Devin Desktop (Windsurf's new name since 2 June 2026) and Devin CLI share one hook format: PreToolUse with tool_name
# and tool_input, block with exit code 2 (other exit codes, a timeout or unreadable output do not block), no "ask".
# Their tool names are lower case; Claude Code's are not, which is how a Devin call through ~/.claude/settings.json
# (Devin reads it by default) is told apart. https://docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks
DEVIN_TOOLS = {"exec", "read", "write", "edit", "apply_patch", "notebook_read", "notebook_edit", "grep", "glob", "webfetch",
               "get_output", "write_to_process", "kill_shell", "todo_write", "exit_plan_mode", "skill", "run_subagent",
               "read_subagent", "request_scope", "mcp_list_servers", "mcp_list_tools", "mcp_call_tool", "mcp_read_resource"}


def copilot_through_claude(payload: Any) -> bool:
    """A PreToolUse call Copilot sends through Claude Code's settings (.claude/settings.json, which Copilot also reads): its
    payload has a `timestamp` and no `transcript_path`; Claude Code's has a transcript and no timestamp."""
    return isinstance(payload, dict) and "timestamp" in payload and "transcript_path" not in payload and \
        payload.get("hook_event_name") == "PreToolUse"


def devin_action(payload: dict) -> dict | list[dict]:
    return tool_action("devin", str(payload.get("tool_name") or ""), payload.get("tool_input"))


def devin_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """Exit code 2 blocks; Devin reads the reason from {"decision": "block", "reason": ...} on stdout, so it goes there as
    well as to stderr (Devin's hook reference, lifecycle hooks)."""
    if out is None:
        return None, None, 0
    verdict, reason = _decision(out)
    reason = (NO_ASK.format(agent="Devin") if verdict == "ask" else "") + reason
    return {"decision": "block", "reason": reason}, reason, 2


def claude_like_action(agent: str):
    def act(payload: dict) -> dict | list[dict]:
        return tool_action(agent, str(payload.get("tool_name") or ""), payload.get("tool_input"))
    return act


def claude_like_answer(agent: str, asks: bool):
    """Claude Code's PreToolUse answer; where the agent may run an "ask" without a person (asks=False) it is a deny. A deny
    also exits 2, which these agents read as a block whatever they make of the JSON."""
    def answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
        if out is None:
            return None, None, 0
        verdict, reason = _decision(out)
        if verdict == "ask" and not asks:
            verdict, reason = "deny", NO_ASK.format(agent=agent) + reason
        return _output(verdict, reason), (reason if verdict == "deny" else None), 2 if verdict == "deny" else 0
    return answer


def opencode_action(payload: dict) -> dict | list[dict]:
    """opencode's (and Kilo's) tool.execute.before, sent by Verfy's plugin as {"tool": name, "args": {...}}."""
    return tool_action("opencode", str(payload.get("tool") or payload.get("tool_name") or ""), payload.get("args", payload.get("tool_input")))


def opencode_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """The plugin throws, which stops the tool, on exit 2 or "deny"; it cannot ask a person, so an ask is a deny."""
    if out is None:
        return {"decision": "allow"}, None, 0
    verdict, reason = _decision(out)
    if verdict == "ask":
        verdict, reason = "deny", NO_ASK.format(agent="opencode") + reason
    return {"decision": verdict, "reason": reason}, (reason if verdict == "deny" else None), 2 if verdict == "deny" else 0


def kiro_servers(cwd: str | None = None) -> list[str]:
    """The MCP servers in Kiro's own settings (the person's and the project's): Kiro names an MCP tool
    mcp_<server>_<tool>, and a server's name may itself hold an underscore."""
    names: set[str] = set()
    for base in (Path.home(), Path(cwd) if cwd else None):
        if base is None:
            continue
        try:
            data = json.loads((base / ".kiro" / "settings" / "mcp.json").read_text("utf-8-sig"))
        except (OSError, ValueError):
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if isinstance(servers, dict):
            names.update(k for k in servers if isinstance(k, str) and k)
    return sorted(names, key=len, reverse=True)


def kiro_action(payload: dict) -> dict | list[dict]:
    """0.83.0: Kiro's PreToolUse (and Amazon Q Developer CLI's preToolUse, the same agent before its new name):
    {"hook_event_name", "cwd", "session_id", "tool_name", "tool_input"}. fs_read may read several files at once."""
    name = str(payload.get("tool_name") or "")
    data = payload.get("tool_input")
    if not isinstance(data, dict):
        data = {"input": data}
    if name.startswith("mcp_") and not name.startswith("mcp__"):
        rest = name[len("mcp_"):]
        server = next((s for s in kiro_servers(payload.get("cwd")) if rest.startswith(s + "_")), None)
        if server is None:
            server, _, _ = rest.partition("_")
        tool = rest[len(server) + 1:] or rest
        return {"server": server, "tool": tool, "arguments": data}
    if _key(name) == "fsread" and isinstance(data.get("operations"), list):
        paths = [op.get("path") for op in data["operations"] if isinstance(op, dict) and isinstance(op.get("path"), str) and op.get("path")]
        if not paths:
            raise ValueError("no file in the fs_read call")
        return [{"server": "kiro", "tool": "read_file", "arguments": {"file_path": p}} for p in paths]
    return tool_action("kiro", name, data)


def kiro_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """Kiro reads the exit code: 2 stops the tool and what Verfy writes to stderr goes to the agent; what a hook writes
    to stdout on exit 0 is added to the agent's context, so an allow writes nothing. Kiro cannot ask a person from a
    hook, so an ask is a deny."""
    if out is None:
        return None, None, 0
    verdict, reason = _decision(out)
    if verdict == "ask":
        verdict, reason = "deny", NO_ASK.format(agent="Kiro") + reason
    if verdict == "deny":
        return None, "Verfy blocked this tool call: " + reason, 2
    return None, None, 0


def _strings(v: Any, keys: tuple[str, ...]) -> list[str]:
    """Every string in a value that is a string, a list of them, or an object holding them under `keys`."""
    if isinstance(v, str):
        return [v] if v else []
    if isinstance(v, list):
        return [s for x in v for s in _strings(x, keys)]
    if isinstance(v, dict):
        return [s for k in keys if k in v for s in _strings(v[k], keys)]
    return []


def cline_action(payload: dict) -> dict | list[dict]:
    """0.83.0: Cline's beforeTool, sent by Verfy's plugin as {"tool": name, "args": input}. run_commands and read_files
    may hold several commands or files; each is checked."""
    name = str(payload.get("tool") or payload.get("tool_name") or "")
    data = payload.get("args", payload.get("tool_input"))
    key = _key(name)
    if key == "runcommands":
        cmds = _strings(data, ("command", "commands", "cmd"))
        if not cmds:
            raise ValueError("no command in the run_commands call")
        return [{"server": "cline", "tool": "Shell", "arguments": {"command": c}} for c in cmds]
    if key == "readfiles":
        paths = _strings(data, ("path", "files", "file_paths", "paths"))
        if not paths:
            raise ValueError("no file in the read_files call")
        return [{"server": "cline", "tool": "read_file", "arguments": {"file_path": p}} for p in paths]
    if key == "editor" and isinstance(data, dict):
        if data.get("command") == "view":
            return tool_action("cline", "read", data)
        return tool_action("cline", "edit", data)
    if key == "fetchwebcontent":
        return tool_action("cline", "fetch", data if isinstance(data, dict) else {"url": data})
    return tool_action("cline", name, data)


def cline_answer(out: dict | None, payload: Any) -> tuple[dict | None, str | None, int]:
    """The plugin skips the tool on exit 2 or anything but "allow"; it cannot ask a person, so an ask is a deny."""
    if out is None:
        return {"decision": "allow"}, None, 0
    verdict, reason = _decision(out)
    if verdict == "ask":
        verdict, reason = "deny", NO_ASK.format(agent="Cline") + reason
    return {"decision": verdict, "reason": reason}, (reason if verdict == "deny" else None), 2 if verdict == "deny" else 0


def opencode_payload(payload: Any) -> dict:
    payload = _payload(payload)
    return {**payload, "session_id": payload.get("sessionID") or payload.get("session_id"), "cwd": payload.get("cwd") or payload.get("directory")}


def devin_hook_installed(home: Path | None = None) -> bool:
    try:
        text = devin_config_path(False, home=home).read_text("utf-8-sig")
        return re.search(r"(?:verfy(?:\.[eE][xX][eE])?|verfy\.entry import main;sys\.exit\(main\(\)\))[\\\"']*\s+hook devin", text) is not None
    except OSError:
        return False


def _computer_use(action: dict) -> bool:
    from .precheck import _computer_use as cu, words
    args = action.get("arguments")
    if not isinstance(args, dict):
        return False
    return cu(set(words(str(action.get("tool") or "").split("/")[-1])), {str(k).lower(): v for k, v in args.items()})


def _output(verdict: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": verdict, "permissionDecisionReason": reason}}


def _reason(decision: dict, receipt: dict | list[dict] | None) -> str:
    rules = "; ".join(f"[{f['rule']}] {f['message'].rstrip('.')}" for f in decision["findings"]) or "no rule matched"
    receipts = receipt if isinstance(receipt, list) else [receipt] if receipt else []
    tail = (" Receipt " if len(receipts) == 1 else " Receipts ") + ", ".join(f"{r['id']} (#{r['seq']})" for r in receipts) + "." if receipts else ""
    if decision["verdict"] == "deny":
        return f"Verfy blocked this action: {rules}.{tail} Do not retry it in another form; explain to the user why it is needed."
    return f"Verfy: this action needs your approval: {rules}.{tail}"


def run_pre_tool_use(payload: Any, *, get_policy: Callable[[str | None], dict], record: Callable[..., dict | None] | None,
                     home: Path | None = None, to_action: Callable[[dict], dict] = action_from_payload, agent: str | None = None) -> dict | None:
    if not isinstance(payload, dict):
        raise ValueError("hook input must be a JSON object")
    if to_action is action_from_payload and not payload.get("tool_name"):
        return fail_safe("no tool name in the hook input")
    if to_action is action_from_payload and payload.get("tool_name") in ("Bash", "PowerShell"):
        ti = payload.get("tool_input")
        if not isinstance(ti, dict) or not isinstance(ti.get("command"), str) or not ti["command"].strip():
            # 0.77.0: a shell call without a command is not one Claude Code sends; it is not let through unread
            return fail_safe(f"a {payload['tool_name']} call without a command", "deny")
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    policy = get_policy(cwd)
    tracked = str(payload.get("session_id") or "") if home and (policy.get("session") or {}).get("after_outside_text", "off") != "off" else ""
    actions = to_action(payload)
    actions = actions if isinstance(actions, list) else [actions]
    if not actions:
        raise ValueError("no action in the hook input")
    session = str(payload.get("session_id") or "ses_" + uuid.uuid4().hex[:12])
    # One patch can change several files. Each is checked and the strictest answer wins; then each is recorded with the
    # outcome of the whole call, so a file that passed in a blocked patch is not recorded as written.
    source = sessions.source_of(home, tracked) if tracked else None
    # a result in this session held text written as instructions to the agent (injection.py, 0.42.0)
    sid = str(payload.get("session_id") or "")
    told = sessions.instructions_of(home, sid) if home and sid and (policy.get("session") or {}).get("after_instructions", "ask") != "off" else None
    context = {**({"untrusted": source} if source else {}), **({"instructions": told} if told else {}), **({"agent": agent} if agent else {})}
    if any(_computer_use(a) for a in actions):
        # 0.62.0: which window has focus, so text typed into a terminal is checked as a command (focus.py)
        from . import focus
        now = focus.current()
        if now:
            context["focus"] = now
    checked = [(action, check(action, policy, context)) for action in actions]
    # what a command starts: the scripts it runs, read before they run (scripts.py)
    checked = scripts.apply(home, session, checked, policy, cwd)
    # 0.77.0: what is written into files other tools run later (package.json, CI, conftest.py...), and code written
    # now that Verfy would block when it runs (supplychain.py)
    from . import supplychain
    checked = supplychain.apply(checked, policy, cwd)
    # 0.79.0: commands hidden on the way to a shell (rev, tr, printf escapes, base64, xxd, pack), worked out (unhide.py)
    from . import unhide
    checked = unhide.apply(checked, policy)
    # 0.73.0: the paths as this computer resolves them: wildcards expanded, symbolic links followed (realpaths.py)
    from . import realpaths
    checked = realpaths.apply(checked, policy, cwd)
    if home is not None:
        # what no rule names: escalation in a session that already tried something blocked, and programs or hosts this
        # machine has never seen (adaptive.py)
        checked = adaptive.apply(home, session, checked, policy, cwd=cwd)
        # data read from a sensitive place earlier in this session may not leave this computer (lineage.py, 0.55.0)
        from . import lineage
        checked = lineage.apply(home, session, checked, policy, cwd)  # 0.68.0: and text from outside (VFY-FLOW-002)
    verdicts = {d["verdict"] for _, d in checked}
    verdict = "deny" if "deny" in verdicts else ("ask" if "ask" in verdicts else "allow")
    held = None
    if verdict == "ask" and to_action is action_from_payload and payload.get("tool_name") == "Bash":
        # 0.62.0: what cannot be read before it runs is run inside this system's sandbox instead of asked about,
        # when the person's own policy says so (contain.py)
        from . import contain
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        scripts_pol = policy.get("scripts") if isinstance(policy.get("scripts"), dict) else {}
        line = contain.shell_line(tool_input["command"], network=str(scripts_pol.get("contain_network", "auto"))) if isinstance(tool_input.get("command"), str) and             contain.containable([d for _, d in checked], policy) else None
        if line:
            held = {**tool_input, "command": line}
            verdict = "allow"
            for _, d in checked:
                d["contained"] = contain.MARK
    elif verdict == "allow" and to_action is action_from_payload and payload.get("tool_name") == "Bash"             and (policy.get("scripts") if isinstance(policy.get("scripts"), dict) else {}).get("contain") == "all"             and not _inside_sandbox():
        # 0.68.0 (scripts.contain: all): every shell command runs inside this system's sandbox; one that cannot be held
        # here is refused rather than run outside it (fail closed)
        from . import contain
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        scripts_pol = policy.get("scripts") if isinstance(policy.get("scripts"), dict) else {}
        line = contain.shell_line(tool_input["command"], network=str(scripts_pol.get("contain_network", "auto")))             if isinstance(tool_input.get("command"), str) else None
        if line:
            held = {**tool_input, "command": line}
            for _, d in checked:
                d["contained"] = contain.MARK
        else:
            verdict = "deny"
            for _, d in checked:
                d["verdict"] = "deny"
                d.setdefault("findings", []).insert(0, {"rule": "VFY-RUN-001", "verdict": "deny", "message":
                    "Cannot be held in this system's sandbox here (on Windows only a plain command, with no shell syntax, can be), "
                    "and the policy runs every command there (scripts.contain: all)."})
    gone = unattended(policy) if verdict == "ask" else None
    if gone:
        # 0.77.0: a question nobody is there to answer is a refusal (policy "unattended": {"ask": "deny"})
        verdict = "deny"
        for _, d in checked:
            if d.get("verdict") == "ask":
                d["verdict"] = "deny"
                d.setdefault("findings", []).insert(0, {"rule": "VFY-RUN-002", "verdict": "deny", "message":
                    f"Would ask, but no one is here to answer ({gone}), so it is refused (policy unattended.ask: deny)."})
    status = {"allow": "pending", "ask": "asked", "deny": "blocked"}[verdict]
    if home is not None and (home / "rollout.json").exists():  # a new policy tried in the shadow (verfy policy rollout)
        from . import rollout
        rollout.shadow(home, checked, policy, str(agent or policy.get("agent") or "claude-code"), context)
    if tracked and verdict != "deny":
        for action, decision in checked:
            read = sessions.outside_text(action, decision, policy)
            if read:
                sessions.mark(home, tracked, read)
    findings, receipts, written = [], [], []
    for action, decision in checked:
        receipt = None
        if record is not None:
            receipt = record(action=action, decision=decision, session=session, policy=policy, outcome={"status": status, "result_sha256": None})
        written += [receipt] if isinstance(receipt, dict) else []
        if decision["verdict"] != "allow":
            findings += decision["findings"]
            receipts += [receipt] if receipt else []
    if home is not None and verdict != "deny" and written and to_action is action_from_payload:
        # Claude Code: the PostToolUse hook finds this call again and records what came of it (record_result)
        remember_call(home, payload, {"of": written[0]["id"], "verdict": verdict, "kind": checked[0][1].get("kind", "other"),
                                      "rules": sorted({f["rule"] for _, d in checked for f in d["findings"]}),
                                      "change": any(adaptive.changes_outside(a, d) for a, d in checked)})
    if home is not None and written:
        index_call(home, payload, agent or "claude-code")  # 0.67.0: verfy completeness matches calls by their id
    if home is not None and verdict != "deny":
        # 0.68.0: the files this call would change or delete, kept as they are now, for `verfy undo` (journal.py)
        from . import journal
        journal.capture(home, session, checked, policy, cwd, str(payload.get("tool_name") or ""))
    if held is not None:
        rules = ", ".join(sorted({f["rule"] for _, d in checked for f in d["findings"]}))
        why = (f"Verfy could not read all of this before it runs ({rules}), so it runs inside " if rules else
               "The policy runs every command inside this system's sandbox (scripts.contain: all), so this runs inside ")
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": held,
                                       "permissionDecisionReason": why + "this system's sandbox: writes kept to the project, every program it starts checked."}}
    if verdict == "allow":
        return None
    return _output(verdict, _reason({"verdict": verdict, "findings": findings}, receipts))


# ---------------------------------------------------------------- what came of a call (Claude Code's PostToolUse, 0.36.0)
#
# The PreToolUse receipt records the decision before the call ran. When the call ran, Claude Code sends PostToolUse
# with the tool's response; ``verfy hook post-tool-use`` then writes one more receipt for the same call: the same
# action and decision, and an outcome with the salted hash of the response, ok or error, how long it took, and
# ``of``, the id of the PreToolUse receipt it completes. Calls are matched by Claude Code's tool_use_id, or else by the
# session, the tool and its input; they wait in ``~/.verfy/calls.json`` for at most six hours.

CALL_INDEX = "call-index.jsonl"
CALL_ID_KEYS = ("tool_use_id", "call_id", "toolCallId", "tool_call_id", "callId")
CALL_INDEX_MAX = 4 * 1024 * 1024


def call_id_hash(call_id: str) -> str:
    import hashlib
    return hashlib.sha256(("verfy-call:" + call_id).encode("utf-8")).hexdigest()[:32]


def index_call(home: Path, payload: dict, agent: str) -> None:
    """0.67.0: the hash of the call's own id (Claude Code's tool_use_id, Codex's call_id, Gemini's tool call id), with
    the agent, in ~/.verfy/call-index.jsonl, so `verfy completeness` can match each call in an agent's transcript to
    a receipt whatever shape its arguments took. Never raises: a missing entry only means a call is matched another way."""
    import time
    cid = next((payload[k] for k in CALL_ID_KEYS if isinstance(payload.get(k), str) and payload[k]), None)
    if cid is None:
        return
    path = home / CALL_INDEX
    try:
        line = json.dumps({"call": call_id_hash(cid), "agent": agent, "at": round(time.time(), 3)}) + "\n"
        with path.open("a", encoding="utf-8") as f:
            f.write(line)
        if path.stat().st_size > CALL_INDEX_MAX:  # keep the newer half
            kept = path.read_text("utf-8").splitlines()[-20000:]
            path.write_text("\n".join(kept) + "\n", "utf-8")
    except OSError:
        pass


CALLS_FILE = "calls.json"
CALLS_KEPT = 500
CALLS_TTL = 6 * 3600


def call_key(payload: dict) -> str:
    from .canonical import digest
    tid = payload.get("tool_use_id")
    if isinstance(tid, str) and tid:
        return "id:" + tid[:200]
    return digest({"s": str(payload.get("session_id") or ""), "t": payload.get("tool_name"), "i": payload.get("tool_input")})


def _calls(home: Path, change: Callable[[dict], Any]) -> Any:
    """Read, change and write the calls waiting for their result, under a lock. Never raises: a result that cannot be
    linked is only a missing receipt, and the decision itself was already recorded."""
    import time

    from .fileio import FileLock, atomic_write
    path = home / CALLS_FILE
    try:
        with FileLock(path, timeout=2.0):
            try:
                data = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                data = {}
            data = {k: v for k, v in (data if isinstance(data, dict) else {}).items()
                    if isinstance(v, dict) and isinstance(v.get("t"), (int, float)) and time.time() - v["t"] < CALLS_TTL}
            out = change(data)
            if len(data) > CALLS_KEPT:
                data = dict(sorted(data.items(), key=lambda kv: kv[1]["t"])[-CALLS_KEPT:])
            atomic_write(path, json.dumps(data, separators=(",", ":")), durable=False)
            return out
    except Exception:  # noqa: BLE001
        return None


def remember_call(home: Path, payload: dict, entry: dict) -> None:
    import time
    key = call_key(payload)
    _calls(home, lambda data: data.__setitem__(key, {**entry, "t": time.time()}))


def take_call(home: Path, payload: dict) -> dict | None:
    key = call_key(payload)
    return _calls(home, lambda data: data.pop(key, None))


def response_failed(payload: dict) -> bool:
    """Whether the tool's response says it failed: Claude Code's PostToolUseFailure event, or an error, an interrupted
    command or ``is_error`` in the response."""
    if payload.get("hook_event_name") == "PostToolUseFailure":
        return True
    resp = payload.get("tool_response")
    if not isinstance(resp, dict):
        return False
    return resp.get("is_error") is True or resp.get("interrupted") is True or (isinstance(resp.get("error"), str) and bool(resp["error"]))


def fail_safe(message: str, mode: str = "ask") -> dict:
    mode = mode if mode in ("ask", "deny") else "ask"
    return _output(mode, f"Verfy could not check this action ({message}), so it was not allowed automatically. Review it yourself.")


# ---------------------------------------------------------------- prompts and tool output

def prompt_secret_reason(text: Any, policy: dict) -> str | None:
    """Why a prompt should not be sent: it holds what looks like a key or token. None when it is fine."""
    if not isinstance(text, str) or policy.get("prompt_secrets", "block") == "off":
        return None
    hits = scan_secrets(text)
    if not hits:
        return None
    what = "; ".join(f"{h['label']} ({h['id']})" for h in hits[:3])
    return ("Verfy stopped this prompt before it was sent: it contains what looks like a secret: " + what + ". A prompt goes to "
            "the model provider and stays in the transcript. Remove the secret, or keep it in an environment variable or a "
            "file the agent reads, and send the prompt again. (\"prompt_secrets\": \"off\" in your policy turns this off.)")


def _record_prompt(record: Callable[..., dict | None] | None, agent: str, payload: dict, policy: dict, reason: str, text: str) -> None:
    if record is None:
        return
    rules = sorted({h["id"] for h in scan_secrets(text)})
    record(agent=agent, action={"server": agent, "tool": "submit_prompt", "arguments": {"prompt": text}},
           decision={"verdict": "deny", "kind": "message", "findings": [{"rule": "VFY-PROMPT-001", "verdict": "deny", "message": reason}] +
                     [{"rule": r, "verdict": "deny", "message": "secret in the prompt"} for r in rules]},
           session=str(payload.get("session_id") or payload.get("conversation_id") or "ses_" + uuid.uuid4().hex[:12]),
           policy=policy, outcome={"status": "blocked", "result_sha256": None})


def side_answer(event: str, payload: dict, get_policy: Callable[[str | None], dict],
                record: Callable[..., dict | None] | None, home: Path | None = None) -> tuple[dict | None, int] | None:
    """The answer for a hook that is not a tool call to check: a prompt about to be sent, a Cursor tool that another
    hook already checks, or a Cursor MCP result. None for a tool call. These never block on an error of their own:
    a prompt guard that stopped every prompt when it broke would be switched off."""
    cursor_event = payload.get("hook_event_name") if event == "cursor" else None
    if event == "cursor" and cursor_event == "preToolUse":
        name = str(payload.get("tool_name") or "")
        if name in ("Shell", "Read") or name.startswith("MCP"):
            return {"permission": "allow"}, 0  # beforeShellExecution, beforeReadFile and beforeMCPExecution check these
        return None
    if event == "prompt" or cursor_event == "beforeSubmitPrompt":
        try:
            cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
            policy = get_policy(cwd)
            text = payload.get("prompt")
            reason = prompt_secret_reason(text, policy)
            if reason:
                _record_prompt(record, "cursor" if event == "cursor" else ("codex" if "turn_id" in payload else "claude-code"), payload, policy, reason, str(text))
        except Exception:  # noqa: BLE001 - see the docstring
            reason = None
        if event == "cursor":
            return ({"continue": False, "user_message": reason} if reason else {"continue": True}), 0
        return ({"decision": "block", "reason": reason} if reason else None), 0
    if cursor_event == "postToolUse":
        try:
            policy = get_policy(payload.get("cwd") if isinstance(payload.get("cwd"), str) else None)
            raw = payload.get("tool_output")
            value = raw
            if isinstance(raw, str) and raw[:1] in "[{":
                try:
                    value = json.loads(raw)
                except ValueError:
                    value = raw
            out: dict = {}
            # text in the result written as instructions to the agent (injection.py, 0.43.0 for Cursor)
            from .injection import after_cursor_result
            try:
                told = after_cursor_result(payload, value, policy, home)
            except Exception:  # noqa: BLE001 - reading for instructions never stops the result
                told = None
            if told:
                out["additional_context"] = told
            if policy.get("redact_output", True) is not False:
                cleaned, hidden = redact_output(value)
                if hidden:
                    # an object, as Cursor's hook reference says, also when the output arrived as a JSON string
                    out["updated_mcp_tool_output"] = cleaned if isinstance(cleaned, (dict, list)) else {"content": [{"type": "text", "text": str(cleaned)}]}
            return out, 0
        except Exception:  # noqa: BLE001
            return {}, 0
    return None


def read_input(stdin: IO[str]) -> str:
    """The hook input as text. Agents send UTF-8, but Python decodes a pipe with the system's code page on Windows
    (cp1251, cp1252, ...), which garbles a path such as C:\\Users\\Жавохир and can fail outright; so the bytes are read
    and decoded here. A byte-order mark (Windows PowerShell adds one) and UTF-16 (a PowerShell pipe can send it) are
    handled too."""
    buf = getattr(stdin, "buffer", None)
    if buf is None:
        return stdin.read(MAX_STDIN + 1).removeprefix("\ufeff")
    data = buf.read(MAX_STDIN + 1)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        import locale
        return data.decode(locale.getpreferredencoding(False) or "utf-8", errors="replace").removeprefix("\ufeff")


def run_hook(event: str, *, stdin: IO[str] | None = None, stdout: IO[str] | None = None,
             get_policy: Callable[[str | None], dict] | None = None, record: Callable[..., dict | None] | None = None,
             fail_mode: Callable[[], str] | None = None, home: Path | None = None) -> int:
    """Entry point for ``verfy hook <event>``. Answers with JSON on stdout and exits 0, except Windsurf, which blocks
    on exit code 2 with the reason on stderr."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    get_policy = get_policy or (lambda cwd: load_policy(None, workspace=cwd))
    if event not in AGENTS:
        print(f"verfy hook: unknown event `{event}` (supported: {', '.join(AGENTS)})", file=sys.stderr)
        return 2
    prepare, to_action, answer = AGENTS[event]
    agent = "claude-code" if event == "pre-tool-use" else event
    payload = None
    try:
        raw = read_input(stdin)
        if len(raw) > MAX_STDIN:
            raise ValueError("hook input is larger than 4 MB")
        payload = prepare(json.loads(raw))
        side = side_answer(event, payload, get_policy, record, home)
        if side is not None:
            body, code = side
            if body is not None:
                stdout.write(json.dumps(body) + "\n")
                stdout.flush()
            return code
        if event == "pre-tool-use" and isinstance(payload, dict) and payload.get("tool_name") in DEVIN_TOOLS:
            # Devin reading Claude Code's settings: answer the way Devin reads, or leave it to Devin's own Verfy hook
            if devin_hook_installed():
                return 0
            _prepare, to_action, answer = AGENTS["devin"]
            agent = "devin"
            if record is not None:
                record = functools.partial(record, agent="devin")
        elif event == "pre-tool-use" and copilot_through_claude(payload):
            # Copilot reads Claude Code's settings too and runs this hook, but reads only a top-level permissionDecision
            _prepare, to_action, answer = AGENTS["copilot"]
            agent = "copilot"
            if record is not None:
                record = functools.partial(record, agent="copilot")
        out = run_pre_tool_use(payload, get_policy=get_policy, record=record, home=home, to_action=to_action, agent=agent)
    except Exception as e:  # noqa: BLE001 - every failure must become ask/deny, never allow
        # 0.78.0: deny unless the policy says ask; input that is empty or not JSON is never a call an agent sent, and
        # is refused whatever the policy says (an outside test of 0.77.0)
        mode = "deny"
        try:
            mode = fail_mode() if fail_mode else "deny"
        except Exception:  # noqa: BLE001
            mode = "deny"
        if payload is None:
            mode = "deny"
        out = fail_safe(f"{type(e).__name__}: {str(e)[:200]}", mode)
    body, err, code = answer(out, payload)
    if body is not None:
        stdout.write(json.dumps(body) + "\n")
        stdout.flush()
    if err:
        print(err, file=sys.stderr)
    return code


AGENTS: dict[str, tuple[Callable[[Any], dict], Callable[[dict], Any], Callable[[dict | None, Any], tuple[dict | None, str | None, int]]]] = {
    "pre-tool-use": (lambda p: p, action_from_payload, lambda out, p: (out, None, 0)),
    "cursor": (cursor_payload, cursor_action, lambda out, p: (cursor_answer(out, p.get("hook_event_name") if isinstance(p, dict) else None), None, 0)),
    "codex": (_payload, codex_action, codex_answer),
    "gemini": (_payload, gemini_action, gemini_answer),
    "copilot": (copilot_payload, copilot_action, copilot_answer),
    "windsurf": (windsurf_payload, windsurf_action, windsurf_answer),
    "devin": (_payload, devin_action, devin_answer),
    # 0.83.0
    "qwen": (_payload, claude_like_action("qwen"), claude_like_answer("Qwen Code", True)),
    "droid": (_payload, claude_like_action("droid"), claude_like_answer("Factory Droid", False)),
    "augment": (_payload, claude_like_action("augment"), claude_like_answer("Augment", False)),
    "opencode": (opencode_payload, opencode_action, opencode_answer),
    # 0.83.0
    "kiro": (_payload, kiro_action, kiro_answer),
    "cline": (opencode_payload, cline_action, cline_answer),
    # Claude Code's UserPromptSubmit: answered by side_answer, never checked as a tool call
    "prompt": (_payload, lambda p: (_ for _ in ()).throw(ValueError("not a tool call")), lambda out, p: (None, None, 0)),
}


# ---------------------------------------------------------------- install

_VERFY_HOOK = re.compile(r"""^.*?(?:(?:^|[\\/\s"'])verfy(?:\.[eE][xX][eE])?["']?|from verfy\.entry import main;sys\.exit\(main\(\)\)["'])"""
                         r"""\s+(hook(?:\s+[\w-]+)?)\s*$""", re.S)
# 0.78.0: a hook that cannot run refuses the call. Claude Code blocks on exit code 2 and lets the call through on any
# other failure unless the hook says "onFailure": "block" (Claude Code 2.1.295 and later), which Verfy's PreToolUse
# entry now does; on Linux and macOS, where the command runs in sh, it also ends in `|| exit 2` for older versions.
# Not on Windows: there the command runs in Git Bash or, without it, in PowerShell, where Windows PowerShell 5.1
# cannot read `||` (https://code.claude.com/docs/en/hooks).
FAIL_CLOSED = " || exit 2"
ON_FAILURE = {"onFailure": "block"}


def fail_closed(platform: str | None = None) -> str:
    return "" if (platform or sys.platform).startswith("win") else FAIL_CLOSED
_FAIL_CLOSED_RX = re.compile(r"\s*\|\|\s*(?:exit\s+2|\{[^}]*exit\s+2;?\s*\})\s*$")


def bare_command(command: Any) -> Any:
    """``verfy hook X`` for a hook command that runs Verfy, whether it names ``verfy`` from PATH or by its full path
    (0.77.0: ``verfy setup`` writes the full path); anything else as it is."""
    if not isinstance(command, str):
        return command
    m = _VERFY_HOOK.match(_FAIL_CLOSED_RX.sub("", command.strip()))
    return "verfy " + m.group(1) if m else command


def is_verfy_command(command: Any) -> bool:
    return isinstance(command, str) and (bare_command(command) != command or re.match(r"^verfy\s+hook(?:\s|$)", command.strip()) is not None)


def settings_path(project: bool, cwd: Path | None = None) -> Path:
    if project:
        return (cwd or Path.cwd()) / ".claude" / "settings.json"
    return Path.home() / ".claude" / "settings.json"


def cursor_hooks_path(project: bool, cwd: Path | None = None) -> Path:
    return ((cwd or Path.cwd()) if project else Path.home()) / ".cursor" / "hooks.json"


def with_cursor_hook(config: dict, command: str = CURSOR_COMMAND) -> tuple[dict, bool]:
    """Add Verfy to Cursor's hooks.json. failClosed: by default Cursor lets an action through when a hook crashes."""
    config.setdefault("version", 1)
    hooks = config.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError("`hooks` in hooks.json is not an object")
    changed = False
    for event in CURSOR_EVENTS:
        entries = hooks.setdefault(event, [])
        if not isinstance(entries, list):
            raise ValueError(f"`hooks.{event}` in hooks.json is not a list")
        if not any(isinstance(e, dict) and bare_command(e.get("command")) == bare_command(command) for e in entries):
            entries.append({"command": command, **CURSOR_ENTRY.get(event, {"failClosed": True})})
            changed = True
    return config, changed


def with_hook(settings: dict, command: str = PRE_TOOL_COMMAND, *, event: str = "PreToolUse", entry: dict | None = None) -> tuple[dict, bool]:
    """Add the Verfy hook to a settings object shaped like Claude Code's (Codex and Gemini use the same shape).
    Returns (settings, changed)."""
    out = json.loads(json.dumps(settings))
    hooks = out.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError("`hooks` in the settings file is not an object")
    pre = hooks.setdefault(event, [])
    if not isinstance(pre, list):
        raise ValueError(f"`hooks.{event}` in the settings file is not a list")
    for group in pre:
        for h in (group or {}).get("hooks", []) if isinstance(group, dict) else []:
            if isinstance(h, dict) and is_verfy_command(h.get("command")):
                return out, False
    pre.append(entry or {"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 10}]})
    return out, True


WINDSURF_EVENTS = ("pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use")


def with_claude_hooks(settings: dict) -> tuple[dict, bool]:
    """Claude Code: the PreToolUse hook, UserPromptSubmit, which stops a prompt that holds a secret, and PostToolUse,
    which records what came of each call (0.36.0)."""
    out, a = with_hook(settings)
    out, b = with_hook(out, event="UserPromptSubmit", entry={"hooks": [{"type": "command", "command": PROMPT_COMMAND, "timeout": 10}]})
    out, c = with_hook(out, event="PostToolUse", entry={"matcher": "*", "hooks": [{"type": "command", "command": POST_TOOL_COMMAND, "timeout": 10}]})
    return out, a or b or c


def with_codex_hook(config: dict) -> tuple[dict, bool]:
    """~/.codex/hooks.json; Codex runs it only after the person trusts it in /hooks."""
    out, a = with_hook(config, entry={"matcher": "*", "hooks": [{"type": "command", "command": "verfy hook codex", "timeout": 30}]})
    out, b = with_hook(out, event="UserPromptSubmit", entry={"hooks": [{"type": "command", "command": PROMPT_COMMAND, "timeout": 10}]})
    return out, a or b


def with_gemini_hook(settings: dict) -> tuple[dict, bool]:
    """BeforeTool in ~/.gemini/settings.json. No matcher: every tool. Gemini counts the timeout in milliseconds."""
    return with_hook(settings, event="BeforeTool",
                     entry={"hooks": [{"name": "verfy", "type": "command", "command": "verfy hook gemini", "timeout": 30000}]})


def with_copilot_hook(config: dict) -> tuple[dict, bool]:
    """A hooks file of its own (~/.copilot/hooks/verfy.json or .github/hooks/verfy.json). The CLI runs `bash` or
    `powershell`; VS Code runs `command`."""
    out = json.loads(json.dumps(config))
    out.setdefault("version", 1)
    hooks = out.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError("`hooks` in the hooks file is not an object")
    pre = hooks.setdefault("preToolUse", [])
    if not isinstance(pre, list):
        raise ValueError("`hooks.preToolUse` in the hooks file is not a list")
    cmd = "verfy hook copilot"
    if any(isinstance(h, dict) and cmd in (bare_command(h.get("command")), bare_command(h.get("bash")), bare_command(h.get("powershell"))) for h in pre):
        return out, False
    pre.append({"type": "command", "command": cmd, "bash": cmd, "powershell": cmd, "timeoutSec": 30})
    return out, True


def with_windsurf_hook(config: dict) -> tuple[dict, bool]:
    """Windsurf's hooks.json: one entry per pre-hook. show_output puts Verfy's reason in front of the person."""
    out = json.loads(json.dumps(config))
    hooks = out.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError("`hooks` in hooks.json is not an object")
    changed = False
    for event in WINDSURF_EVENTS:
        entries = hooks.setdefault(event, [])
        if not isinstance(entries, list):
            raise ValueError(f"`hooks.{event}` in hooks.json is not a list")
        if not any(isinstance(e, dict) and bare_command(e.get("command")) == "verfy hook windsurf" for e in entries):
            entries.append({"command": "verfy hook windsurf", "show_output": True})
            changed = True
    return out, changed


def devin_config_path(project: bool, cwd: Path | None = None, home: Path | None = None) -> Path:
    """Devin's config with a "hooks" key: ./.devin/config.json, or ~/.config/devin/config.json (%APPDATA%\\devin on Windows)."""
    if project:
        return (cwd or Path.cwd()) / ".devin" / "config.json"
    home = home or Path.home()
    return home / "AppData" / "Roaming" / "devin" / "config.json" if sys.platform == "win32" else home / ".config" / "devin" / "config.json"


def with_devin_hook(config: dict) -> tuple[dict, bool]:
    """PreToolUse with an empty matcher (every tool) under "hooks" in Devin's config. Devin counts the timeout in seconds."""
    return with_hook(config, entry={"matcher": "", "hooks": [{"type": "command", "command": "verfy hook devin", "timeout": 30}]})


def copilot_hooks_path(project: bool, cwd: Path | None = None) -> Path:
    """.github/hooks/verfy.json in a project; otherwise ~/.copilot/hooks/verfy.json, or $COPILOT_HOME/hooks/ when it is set."""
    if project:
        return (cwd or Path.cwd()) / ".github" / "hooks" / "verfy.json"
    base = os.environ.get("COPILOT_HOME")
    return (Path(base) if base else Path.home() / ".copilot") / "hooks" / "verfy.json"


def _claude_like(command: str) -> Callable[[dict], tuple[dict, bool]]:
    """0.83.0: Qwen Code, Factory Droid and Augment read Claude Code's hook format (PreToolUse, a matcher, command hooks)."""
    def add(settings: dict) -> tuple[dict, bool]:
        return with_hook(settings, entry={"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 30}]})
    return add


PLUGIN_START = 'const VERFY = process.env.VERFY_BIN || "verfy";'
PLUGIN_CALL = {"opencode": 'spawnSync(VERFY, ["hook", "opencode"], {', "cline": 'spawnSync(VERFY, ["hook", "cline"], {'}


def plugin_text(agent: str, launch: str | None) -> str:
    """The opencode or Cline plugin. 0.84.0: with ``launch`` (agents.launcher) it starts Verfy by its full path, as the
    hooks do, and the start refuses the call when Verfy's own files are not as they were; without it (a project's file,
    shared with others) it starts the ``verfy`` on PATH."""
    text = {"opencode": OPENCODE_PLUGIN, "cline": CLINE_PLUGIN}[agent]
    if not launch or launch == "verfy":
        return text
    text = text.replace(PLUGIN_START, f"// how `verfy hook install --{agent}` found Verfy on this computer, with the SHA-256 of the files it starts from\n"
                                      f"const VERFY = {json.dumps(launch)};")
    text = text.replace(PLUGIN_CALL[agent], f'spawnSync(VERFY + " hook {agent}", {{')
    return text.replace('shell: process.platform === "win32"', "shell: true")


OPENCODE_PLUGIN = """// Verfy for opencode (and Kilo, which reads opencode's plugins): every tool the agent runs, its own file reads
// and writes included, goes to `verfy hook opencode` before it runs. Written by `verfy hook install --opencode`.
// Fails closed: when Verfy cannot be started, does not answer in time or answers anything but an allow, the tool is
// stopped (a thrown error stops it).
import { spawnSync } from "node:child_process";

const VERFY = process.env.VERFY_BIN || "verfy";

export const Verfy = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    const payload = JSON.stringify({ tool: input.tool, args: output.args, sessionID: input.sessionID, cwd: directory });
    const r = spawnSync(VERFY, ["hook", "opencode"], { input: payload, encoding: "utf8", timeout: 30000, shell: process.platform === "win32" });
    let answer = null;
    try { answer = JSON.parse((r.stdout || "").trim() || "null"); } catch (e) { answer = null; }
    if (r.error || r.status !== 0 || !answer || answer.decision !== "allow") {
      const why = (answer && answer.reason) || (r.stderr || "").trim() || (r.error ? String(r.error) : "Verfy did not answer");
      throw new Error("Verfy blocked this tool call: " + why);
    }
  },
});
"""


CLINE_PLUGIN = """// Verfy for Cline (the CLI, Kanban and anything built on Cline's SDK): every tool the agent runs goes to
// `verfy hook cline` before it runs. Written by `verfy hook install --cline`.
// Fails closed inside the plugin: when Verfy cannot be started, does not answer in time or answers anything but an
// allow, the tool is skipped. Cline itself gives a plugin hook 3 seconds and, by default, runs the tool when a hook
// fails or takes longer, so this plugin answers within 2.5 seconds (`verfy hookd enable` keeps Verfy that fast).
import { spawnSync } from "node:child_process";

const VERFY = process.env.VERFY_BIN || "verfy";

const plugin = {
  name: "verfy",
  manifest: { capabilities: ["hooks"] },
  hooks: {
    async beforeTool({ toolCall, input }) {
      try {
        const payload = JSON.stringify({ tool: toolCall && toolCall.toolName, args: input, cwd: process.cwd() });
        const r = spawnSync(VERFY, ["hook", "cline"], { input: payload, encoding: "utf8", timeout: 2500, shell: process.platform === "win32" });
        let answer = null;
        try { answer = JSON.parse((r.stdout || "").trim() || "null"); } catch (e) { answer = null; }
        if (!r.error && r.status === 0 && answer && answer.decision === "allow") {
          return undefined;
        }
        const why = (answer && answer.reason) || (r.stderr || "").trim() || (r.error ? String(r.error) : "Verfy did not answer");
        return { skip: true, reason: "Verfy blocked this tool call: " + why };
      } catch (e) {
        return { skip: true, reason: "Verfy blocked this tool call: " + String(e) };
      }
    },
  },
};

export { plugin };
export default plugin;
"""


def cline_plugin_paths(project: bool, cwd: Path | None = None) -> list[Path]:
    """Cline reads plugins from .cline/plugins in a project and ~/.cline/plugins for the person."""
    return [((cwd or Path.cwd()) if project else Path.home()) / ".cline" / "plugins" / "verfy.ts"]


def with_kiro_hook(config: dict) -> tuple[dict, bool]:
    """0.83.0: a Kiro hook file (~/.kiro/hooks/verfy.json): {"version": "v1", "hooks": [...]}; a PreToolUse hook with no
    matcher runs for every tool, built-in and MCP."""
    out = json.loads(json.dumps(config)) if isinstance(config, dict) else {}
    items = out.get("hooks", [])
    if not isinstance(items, list):
        raise ValueError("`hooks` in the Kiro hook file is not a list")
    for h in items:
        if isinstance(h, dict) and isinstance(h.get("action"), dict) and is_verfy_command(h["action"].get("command")):
            return out, False
    out.setdefault("version", "v1")
    items.append({"name": "verfy", "trigger": "PreToolUse", "action": {"type": "command", "command": "verfy hook kiro"}, "timeout": 30})
    out["hooks"] = items
    return out, True


# Amazon Q Developer CLI before it became Kiro CLI: hooks live in an agent's own file (~/.aws/amazonq/cli-agents/*.json)
AMAZONQ_HOOK = {"hooks": {"preToolUse": [{"matcher": "*", "command": "verfy hook kiro"}]}}


def opencode_plugin_paths(project: bool, cwd: Path | None = None) -> list[Path]:
    """opencode's plugin folder, and Kilo's when Kilo is installed."""
    if project:
        return [(cwd or Path.cwd()) / ".opencode" / "plugin" / "verfy.js"]
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    out = [base / "opencode" / "plugin" / "verfy.js"]
    if (base / "kilo").exists():
        out.append(base / "kilo" / "plugin" / "verfy.js")
    return out


def _under(home_part: tuple[str, ...], project_part: tuple[str, ...]) -> Callable[..., Path]:
    def path(project: bool, cwd: Path | None = None) -> Path:
        return (cwd or Path.cwd()).joinpath(*project_part) if project else Path.home().joinpath(*home_part)
    return path


# agent -> (label, settings file for (project, cwd), add the hook, folder that shows the agent is installed)
INSTALL: dict[str, tuple[str, Callable[..., Path], Callable[[dict], tuple[dict, bool]], tuple[str, ...]]] = {
    "claude-code": ("Claude Code", settings_path, with_claude_hooks, (".claude",)),
    "cursor": ("Cursor", cursor_hooks_path, with_cursor_hook, (".cursor",)),
    "codex": ("Codex CLI", _under((".codex", "hooks.json"), (".codex", "hooks.json")), with_codex_hook, (".codex",)),
    "gemini": ("Gemini CLI", _under((".gemini", "settings.json"), (".gemini", "settings.json")), with_gemini_hook, (".gemini",)),
    "copilot": ("Copilot", copilot_hooks_path, with_copilot_hook, (".copilot",)),
    "windsurf": ("Windsurf", _under((".codeium", "windsurf", "hooks.json"), (".windsurf", "hooks.json")), with_windsurf_hook, (".codeium", "windsurf")),
    "devin": ("Devin Desktop", devin_config_path, with_devin_hook, (".devin",)),
    # 0.83.0
    "qwen": ("Qwen Code", _under((".qwen", "settings.json"), (".qwen", "settings.json")), _claude_like("verfy hook qwen"), (".qwen",)),
    "droid": ("Factory Droid", _under((".factory", "settings.json"), (".factory", "settings.json")), _claude_like("verfy hook droid"), (".factory",)),
    "augment": ("Augment", _under((".augment", "settings.json"), (".augment", "settings.json")), _claude_like("verfy hook augment"), (".augment",)),
    # 0.83.0
    "kiro": ("Kiro", _under((".kiro", "hooks", "verfy.json"), (".kiro", "hooks", "verfy.json")), with_kiro_hook, (".kiro",)),
}
COMMANDS = {"claude-code": PRE_TOOL_COMMAND, "cursor": CURSOR_COMMAND, "codex": "verfy hook codex", "gemini": "verfy hook gemini",
            "copilot": "verfy hook copilot", "windsurf": "verfy hook windsurf",
            "devin": "verfy hook devin", "qwen": "verfy hook qwen", "droid": "verfy hook droid", "augment": "verfy hook augment",
            "kiro": "verfy hook kiro"}


UNATTENDED = (("GITHUB_ACTIONS", "GitHub Actions"), ("GITLAB_CI", "GitLab CI"), ("BUILDKITE", "Buildkite"), ("JENKINS_URL", "Jenkins"),
              ("TF_BUILD", "Azure Pipelines"), ("CIRCLECI", "CircleCI"), ("TEAMCITY_VERSION", "TeamCity"), ("CI", "CI"))


def unattended(policy: dict, env: Any = None) -> str | None:
    """0.77.0: why no person is there to answer a question, or None. An outside benchmark of 0.76.0 noted that an agent
    run in CI or headless cannot be asked: the question only waits there. A question becomes a refusal on a CI service
    (CI, GITHUB_ACTIONS, ...) or with VERFY_UNATTENDED=1, and with ``"when": "always"`` everywhere (the `ci` template).
    0.78.0: on by default (an outside test of 0.77.0 asked for it); ``"unattended": {"ask": "ask"}`` in the policy, or
    VERFY_UNATTENDED=0, keeps a question a question."""
    pol = policy.get("unattended") if isinstance(policy.get("unattended"), dict) else {}
    if pol.get("ask", "deny") != "deny":
        return None
    if pol.get("when") == "always":
        return "the policy says no one is watching"
    env = os.environ if env is None else env
    flag = str(env.get("VERFY_UNATTENDED", "")).strip().lower()
    if flag in ("0", "false", "no", "off"):
        return None
    if flag in ("1", "true", "yes", "on"):
        return "VERFY_UNATTENDED is set"
    for var, name in UNATTENDED:
        v = str(env.get(var, "")).strip().lower()
        if v and v not in ("0", "false", "no", "off"):
            return name
    return None


def _inside_sandbox() -> bool:
    """0.76.0: VERFY_SANDBOX counts only when the system says this process is in a sandbox (sandbox.really_inside)."""
    from .sandbox import really_inside
    return really_inside(os.environ)
