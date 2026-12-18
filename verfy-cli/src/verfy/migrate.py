"""``verfy migrate``: move from another agent guard to Verfy in one command (0.77.0).

An outside benchmark of 0.76.0 asked for a painless move: other guards (dcg, CC Safety Net, Pipelock, Rampart, HOL
Guard and the like) are hooks in the same settings files Verfy uses. Two guards on one hook event check every call
twice and can disagree, so moving means taking the old hook out and putting Verfy's in.

``verfy migrate`` lists every hook in the agents' own settings files (user and project) that is not Verfy's, and
names the guard when its command says which one it is. Nothing changes until ``--write``, and then only the hooks of
the guards named with ``--from`` (or every other guard hook with ``--from all``) are taken out, with a backup of each
file, and Verfy's hooks are added as ``verfy setup --write`` adds them.

The other guard's own rules are not read: each has its own format, and turning them into Verfy rules by guessing could
quietly allow what they blocked. The guard's files stay where they are; what it blocked that Verfy does not, add with
``verfy policy`` (``tools.deny``, ``files.deny_write``, ``network.deny``) and check with ``verfy check``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import agents as agentlib
from . import hook as hooks

# words in a hook command that name a guard: the program or package it runs
KNOWN = (
    ("dcg", r"(?:^|[\\/\s\"'])(?:dcg|destructive[-_]command[-_]guard)(?:\.exe)?(?:[\s\"']|$)"),
    ("CC Safety Net", r"cc[-_]?safety[-_]?net|claude[-_]code[-_]safety[-_]net|safety-net"),
    ("Pipelock", r"\bpipelock\b"),
    ("Rampart", r"\brampart\b"),
    ("HOL Guard", r"\bhol[-_]?guard\b|\bhol\s+(?:guard|hook)\b"),
    ("Termaxa", r"\btermaxa\b"),
    ("OpenGuardrails", r"\bopen[-_]?guardrails\b"),
    ("claude-code-guardrails", r"claude[-_]code[-_]guardrails"),
    ("Sage", r"\bsage[-_](?:hook|guard|mcp)\b|@gendigital/sage|\bsage\s+hook\b"),
    ("AvaKill", r"\bavakill\b"),
    ("cc-safe-setup", r"cc[-_]safe[-_]setup"),
    ("Cordon", r"\bcordon\b"),
    ("AgentLint", r"\bagent[-_]?lint\b"),
    ("guard-pack", r"guard[-_]pack|claude[-_]code[-_]hooks"),
    ("gstack careful", r"\bgstack\b.*\bcareful\b|\bcareful\.sh\b"),
)
GUARD_EVENTS = ("PreToolUse", "BeforeTool", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse",
                "pre_run_command", "pre_mcp_tool_use", "pre_read_code", "pre_write_code")


def slug(name: str) -> str:
    """The name to give --from: `CC Safety Net` is cc-safety-net."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def guard_of(command: str) -> str | None:
    for name, pat in KNOWN:
        if re.search(pat, command, re.I):
            return name
    return None


def _commands(entry: object) -> list[str]:
    """The commands of one hook entry, in any of the agents' shapes."""
    out = []
    if isinstance(entry, dict):
        for k in ("command", "bash", "powershell"):
            if isinstance(entry.get(k), str):
                out.append(entry[k])
        for h in entry.get("hooks") or [] if isinstance(entry.get("hooks"), list) else []:
            out += _commands(h)
    return out


def files(home: Path, cwd: Path) -> list[tuple[agentlib.Agent, Path]]:
    """Every agent settings or hooks file that exists here, user and project level."""
    out, seen = [], set()
    for a in agentlib.AGENTS:
        if not a.hook:
            continue
        _label, where, _add, _dirs = hooks.INSTALL[a.hook]
        for path in (agentlib._home_path(where, home), where(True, cwd)):
            if path.is_file() and path not in seen:
                seen.add(path)
                out.append((a, path))
    return out


def found(home: Path, cwd: Path) -> list[dict]:
    """{"agent", "path", "event", "command", "guard"} for each hook that is not Verfy's."""
    out = []
    for a, path in files(home, cwd):
        try:
            cfg = json.loads(path.read_text("utf-8-sig"))
        except (OSError, ValueError):
            continue
        events = cfg.get("hooks") if isinstance(cfg, dict) else None
        if not isinstance(events, dict):
            continue
        for event, entries in events.items():
            for e in entries if isinstance(entries, list) else []:
                for cmd in _commands(e):
                    if not agentlib.is_verfy_hook(cmd):
                        out.append({"agent": a, "path": path, "event": event, "command": cmd, "guard": guard_of(cmd)})
    return out


def without(cfg: dict, drop: set[str]) -> tuple[dict, bool]:
    """``cfg`` with the hook commands in ``drop`` taken out (an entry left with no command goes too)."""
    out = json.loads(json.dumps(cfg))
    events = out.get("hooks")
    if not isinstance(events, dict):
        return out, False
    changed = False
    for event, entries in list(events.items()):
        if not isinstance(entries, list):
            continue
        kept = []
        for e in entries:
            if isinstance(e, dict) and any(isinstance(e.get(k), str) and e[k] in drop for k in ("command", "bash", "powershell")):
                changed = True
                continue
            if isinstance(e, dict) and isinstance(e.get("hooks"), list):
                inner = [h for h in e["hooks"] if not (isinstance(h, dict) and h.get("command") in drop)]
                if len(inner) != len(e["hooks"]):
                    changed = True
                    if not inner:
                        continue
                    e = {**e, "hooks": inner}
            kept.append(e)
        if kept:
            events[event] = kept
        elif len(kept) != len(entries):
            del events[event]
    return out, changed


def plan(home: Path, cwd: Path, names: list[str]) -> list[dict]:
    """Per file: the text with the chosen guards' hooks taken out (items shaped like agents.plan's, state "remove")."""
    every = found(home, cwd)
    want = {slug(n) for n in names}
    chosen = [h for h in every if h["guard"] and ("all" in want or any(w and w in slug(h["guard"]) for w in want))]
    items = []
    for path in sorted({h["path"] for h in chosen}, key=str):
        drop = {h["command"] for h in chosen if h["path"] == path}
        cfg = json.loads(path.read_text("utf-8-sig"))
        new, changed = without(cfg, drop)
        if changed:
            agent = next(h["agent"] for h in chosen if h["path"] == path)
            items.append({"agent": agent, "kind": "hook", "path": path, "state": "remove",
                          "text": json.dumps(new, indent=2, ensure_ascii=False) + "\n", "removed": sorted(drop)})
    return items
