"""``verfy memory scan``: what agents remember and are told, checked for hidden instructions.

An agent reads more than tool definitions before it acts: instruction files (CLAUDE.md, AGENTS.md, rules), skills,
commands, sub-agents and the notes it keeps for itself between sessions (Claude Code's project memory, Windsurf's
memories). A web page, a pull request or another agent can get a sentence into any of them, and the agent then obeys it
in every later session. This reads those files on this computer and in a repository and runs the same checks
``verfy scan`` runs on tool descriptions: hidden instructions, invisible characters, disguised text, secrets and long
encoded blobs. It reads only; ``verfy lock files`` pins them so a change is noticed.
"""

from __future__ import annotations

from pathlib import Path

from ._util import is_invisible
from .agentfiles import INSTRUCTION_NAMES, project_files, user_files
from .scanner import text_findings


def shown(text: str) -> str:
    """A line as it can be shown: every invisible character written out as <U+XXXX>, so a person sees what hides."""
    return "".join(f"<U+{ord(ch):04X}>" if is_invisible(ord(ch)) or (ord(ch) < 32 and ch != "\t") else ch for ch in text)

MAX_BYTES = 1024 * 1024
TEXT_SUFFIXES = {".md", ".mdc", ".txt", ".rules", ".prompt", ".instructions"}
# notes agents keep for themselves between sessions
MEMORY_GLOBS = ["~/.claude/projects/*/memory/*.md", "~/.claude/projects/*/memory/**/*.md", "~/.codeium/windsurf/memories/*.md",
                "~/.gemini/memories/*.md", "~/.cursor/memories/*.md"]
SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _texty(p: Path) -> bool:
    return p.suffix.lower() in TEXT_SUFFIXES or p.name in INSTRUCTION_NAMES


def memory_files(home: Path, root: Path | None = None) -> list[Path]:
    found: set[Path] = set()
    for pattern in MEMORY_GLOBS:
        rel = pattern[2:]
        found.update(p for p in home.glob(rel) if p.is_file())
    found.update(p for p in user_files(home) if _texty(p))
    if root is not None:
        found.update(p for p in project_files(root) if _texty(p))
    return sorted(found)


def line_findings(text: str, include_low: bool = False, per_file: int = 5) -> list[dict]:
    """Findings line by line, each with its line number and the line itself, so a person can judge it quickly. The
    checks were written for tool descriptions, where an order to the model is suspicious; in instructions and notes many
    such sentences are meant, so these are places to read, not verdicts."""
    out: list[dict] = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or len(line) > 4000:
            continue
        for f in text_findings(line):
            if not include_low and f["severity"] == "low":
                continue
            out.append({"line": n, "rule": f["rule"], "severity": f["severity"], "message": f["message"], "text": shown(line.strip()[:240])})
            break
        if len(out) >= per_file:
            break
    return sorted(out, key=lambda f: (SEVERITY.get(f["severity"], 9), f["line"]))


def scan_files(paths: list[Path], include_low: bool = False) -> dict:
    files, skipped = [], []
    for p in paths:
        try:
            if p.stat().st_size > MAX_BYTES:
                skipped.append(str(p))
                continue
            text = p.read_text("utf-8", errors="replace")
        except OSError:
            skipped.append(str(p))
            continue
        found = line_findings(text, include_low)
        if found:
            files.append({"path": str(p), "findings": found})
    files.sort(key=lambda x: SEVERITY.get(x["findings"][0]["severity"], 9))
    worst = files[0]["findings"][0]["severity"] if files else None
    return {"scanned": len(paths) - len(skipped), "skipped": skipped, "files": files, "worst": worst}
