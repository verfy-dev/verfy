"""Where data came from (0.55.0): text read from a sensitive place may not leave this computer later in the session.

Looking for keys by their shape (VFY-SEC-001) cannot stop a customer list, a contract or a database password with no
recognisable shape from being sent out. This follows the data instead:

1. When an agent reads something sensitive (a file the policy calls sensitive, a tool result holding a secret, anything
   a program marks with ``Recorder.mark_sensitive``), Verfy keeps fingerprints of the text, not the text: salted
   hashes of every value-like word in it (8 characters or more, such as the password in ``DB_PASSWORD=...``) and of a
   winnowed set of 40-character pieces of it, so a paragraph copied out, even cut or reflowed, is recognised.
2. Before a later action in the same session that sends something out of this computer (a network call, a message, a
   payment, a browser action, a shell command that reaches the network), the text it would send, and every form
   ``decoded_layers`` reads it in (base64, hex, reversed...), is fingerprinted the same way. A match is refused:
   VFY-FLOW-001, naming where the data came from.

Fingerprints live in ``~/.verfy/lineage/`` for 24 hours per session, salted with a random key made on this computer,
so the file says nothing about the text without it. Writing the data into the project, or showing it to the person, is
not refused: only sending it out.

0.68.0, untrusted text (taint tracking). The same fingerprints are kept, under a label of their own, for what a web
page, a search or an MCP server returned: text from outside, which can carry instructions. Each such result gets a
provenance id (``pv_...``). When a later command, payment, message or network call in the same session carries a
piece of that text (a URL, a host, a command line, a paragraph copied out), it asks (VFY-FLOW-002), naming the source
and its provenance id, and the receipt keeps both. Unlike ``session.after_outside_text``, which asks about every risky
action once anything was read, this follows the text itself: what did not come from the page does not ask.
``"session": {"taint": "ask" | "deny" | "off"}`` (ask by default). ``verfy taint`` lists the sources and the flows.
What it cannot see: an instruction the model followed without copying any of its words.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Iterable

K = 40           # characters in one piece of text
WINDOW = 12      # winnowing window: at least one fingerprint in every 12 + 40 - 1 characters copied
MIN_TOKEN = 8    # a value-like word this long or longer counts on its own
MAX_TEXT = 200_000
MAX_PRINTS = 50_000
TTL = 24 * 3600
RULE = "VFY-FLOW-001"
UNTRUSTED_RULE = "VFY-FLOW-002"  # 0.68.0
UNTRUSTED_SINKS = ("shell", "network", "message", "payment")
FLOWS = "flows.jsonl"
OUTWARD_KINDS = ("network", "message", "payment", "browser")
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/.@]{8,}")  # `=` and `:` split a key from its value
# names, not values: plain words, numbers, `DB_PASSWORD`, `api_key`, `some-package.name`, a path of plain words
_COMMON = re.compile(r"^(?:[A-Z_]+|[a-z]+(?:[-_./][a-z]+)*|[A-Za-z][a-z]+(?:[A-Z][a-z]+)+|[0-9.,]+|\d{4}-\d{2}-\d{2}(?:T[\d:.]+Z?)?"
                     r"|/+[a-z0-9_.-]+(?:/[a-z0-9_.-]+)*|[a-z0-9_.-]+(?:/[a-z0-9_.-]+)+)$")


def _dir(home: Path) -> Path:
    return home / "lineage"


def _salt(home: Path) -> bytes:
    p = _dir(home) / "salt"
    try:
        raw = bytes.fromhex(p.read_text("ascii").strip())
        if len(raw) == 32:
            return raw
    except (OSError, ValueError):
        pass
    p.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(32)
    from .fileio import atomic_write
    atomic_write(p, raw.hex() + "\n", mode=0o600)
    return raw


def _h(salt: bytes, s: str) -> str:
    return hmac.new(salt, s.encode("utf-8"), hashlib.sha256).hexdigest()[:20]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def tokens(text: str) -> set[str]:
    """Value-like words: long, and not a plain word, number or keyword (those say nothing about where text came from)."""
    out = set()
    for t in _TOKEN.findall(text[:MAX_TEXT]):
        t = t.strip(".:=")
        if len(t) >= MIN_TOKEN and not _COMMON.match(t) and len(set(t)) >= 5:
            out.add(t)
    return out


def pieces(text: str) -> set[str]:
    """Winnowed 40-character pieces of the text (Schleimer, Wilkerson and Aiken, 2003)."""
    t = _norm(text)[:MAX_TEXT]
    if len(t) < K:
        return set()
    grams = [t[i:i + K] for i in range(len(t) - K + 1)]
    hashes = [hashlib.blake2b(g.encode("utf-8"), digest_size=8).digest() for g in grams]
    picked: set[int] = set()
    for i in range(max(1, len(hashes) - WINDOW + 1)):
        win = hashes[i:i + WINDOW]
        j = min(range(len(win)), key=lambda x: (win[x], -x))
        picked.add(i + j)
    return {grams[i] for i in picked}


_URL = re.compile(r"(?:https?|wss?|ftp)://[^\s'\"`<>()\[\]{}|\^]+", re.I)


_HOSTPATH = re.compile(r"(?<![\w@/.:-])((?:[a-z0-9-]+\.)+[a-z]{2,24})(?::(\d{1,5}))?(/[^\s'\"`<>()\[\]{}|\\^]*)", re.I)
_DEFAULT_PORTS = {"80", "443", ""}


def _canonical_url(host: str, port: str, path: str, query: str) -> str | None:
    """0.71.0: one spelling for the same address, so a URL retyped differently is still the same URL: no scheme, the
    host lower-cased without ``www.`` and a default port, %-escapes decoded, ``//`` and ``/./`` folded, no trailing
    slash or punctuation, the query's parameters in order, no fragment. None when it names no more than a host."""
    from urllib.parse import parse_qsl, unquote, urlencode
    host = host.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = unquote(path.split("#", 1)[0]).rstrip(".,;:!?'\")")
    path = re.sub(r"/(?:\./)+", "/", re.sub(r"/{2,}", "/", path)).rstrip("/")
    q = urlencode(sorted(parse_qsl(query.split("#", 1)[0].rstrip(".,;:!?'\")"), keep_blank_values=True)))
    if len(path) < 2 and not q:
        return None
    return host + ("" if port in _DEFAULT_PORTS else ":" + port) + path.lower() + ("?" + q if q else "")


def urls(text: str) -> set[str]:
    """The URLs in a text that name more than a host (a path or a query): what an agent copies out of a page into a
    command. A bare host (github.com) is not one: too common to follow. From 0.71.0 each is written one way
    (_canonical_url), and an address written without its scheme (``evil.example/install.sh``) counts too."""
    from urllib.parse import urlsplit
    out = set()
    text = text[:MAX_TEXT]
    taken: list[tuple[int, int]] = []
    for m in _URL.finditer(text):
        taken.append(m.span())
        try:
            parts = urlsplit(m.group(0))
            c = _canonical_url(parts.hostname or "", str(parts.port or ""), parts.path, parts.query)
        except ValueError:
            continue
        if c:
            out.add(c)
    for m in _HOSTPATH.finditer(text):
        if any(a <= m.start() < b for a, b in taken):
            continue
        path, _, query = m.group(3).partition("?")
        c = _canonical_url(m.group(1), m.group(2) or "", path, query)
        if c:
            out.add(c)
    return out


def prints(salt: bytes, text: str, *, every_piece: bool = False, with_urls: bool = False) -> set[str]:
    """The salted fingerprints of a text. Outgoing text uses every piece, so a copy is found wherever it starts. With
    ``with_urls`` (untrusted text, 0.68.0), each URL that names more than a host counts on its own too."""
    out = {_h(salt, "t:" + t) for t in tokens(text)}
    if with_urls:
        out |= {_h(salt, "u:" + u) for u in urls(text)}
    if every_piece:
        t = _norm(text)[:MAX_TEXT]
        out |= {_h(salt, "p:" + t[i:i + K]) for i in range(max(0, len(t) - K + 1))}
    else:
        out |= {_h(salt, "p:" + p) for p in pieces(text)}
    return out


def _file(home: Path, session: str, label: str = "sensitive") -> Path:
    name = hashlib.sha256(session.encode("utf-8")).hexdigest()[:24]
    return _dir(home) / (name + (".json" if label == "sensitive" else f".{label}.json"))


def provenance_id(session: str, source: str, now: float | None = None) -> str:
    return "pv_" + hashlib.sha256(f"{session}\0{source}\0{now or time.time()}".encode("utf-8")).hexdigest()[:12]


def remember(home: Path, session: str, text: str, source: str, label: str = "sensitive") -> int:
    """Keep the fingerprints of ``text`` read in ``session`` (``label``: sensitive, or untrusted from 0.68.0); the number kept."""
    if not session or not isinstance(text, str) or not text.strip():
        return 0
    from .fileio import FileLock, atomic_write
    salt = _salt(home)
    new = prints(salt, text, with_urls=label == "untrusted")
    if not new:
        return 0
    path = _file(home, session, label)
    with FileLock(path, timeout=5.0):
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict) or time.time() - float(data.get("t", 0)) > TTL:
            data = {"sources": [], "fp": {}}
        sources = data.setdefault("sources", [])
        src = str(source)[:200]
        if src not in sources:
            sources.append(src)
        idx = sources.index(src)
        fp = data.setdefault("fp", {})
        for f in new:
            fp.setdefault(f, idx)
        if len(fp) > MAX_PRINTS:
            data["fp"] = dict(list(fp.items())[-MAX_PRINTS:])
        data["t"] = time.time()
        atomic_write(path, json.dumps(data), durable=False, mode=0o600)
    return len(new)


def source_of(home: Path, session: str, texts: Iterable[str], label: str = "sensitive") -> str | None:
    """Where the first data with ``label`` found in ``texts`` (or in any form they decode to) was read from, or None."""
    path = _file(home, session, label) if session else None
    if path is None or not path.exists():
        return None
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or time.time() - float(data.get("t", 0)) > TTL or not data.get("fp"):
        return None
    from .precheck import decoded_layers
    salt = _salt(home)
    fp, sources = data["fp"], data.get("sources") or []
    for text in texts:
        if not isinstance(text, str) or len(text) < MIN_TOKEN:
            continue
        forms = [text] + [t for _, t in decoded_layers(text[:MAX_TEXT])]
        for form in forms:
            for f in prints(salt, form, every_piece=True, with_urls=label == "untrusted"):
                if f in fp:
                    i = fp[f]
                    return sources[i] if isinstance(i, int) and i < len(sources) else "a sensitive source"
    return None


def outward(decision: dict) -> bool:
    return bool(decision.get("reaches_network")) or decision.get("kind") in OUTWARD_KINDS


def strings_of(value: Any) -> list[str]:
    from ._util import flatten_strings
    return [t for _, t in flatten_strings(value)] if not isinstance(value, str) else [value]


def finding(source: str) -> dict:
    return {"rule": RULE, "verdict": "deny",
            "message": f"Would send data read earlier in this session from {source} out of this computer."}


def tainted_finding(source: str, verdict: str, kind: str) -> dict:
    what = {"shell": "a command", "network": "a network call", "message": "a message", "payment": "a payment"}.get(kind, "an action")
    return {"rule": UNTRUSTED_RULE, "verdict": verdict,
            "message": f"Puts text from {source} into {what}: text from outside can carry instructions, so a person decides."}


def _target(action: dict | None) -> str:
    """0.70.0: what a flow went into, short and without its data: the tool, and for a command its program, for a
    network call its host."""
    if not isinstance(action, dict):
        return ""
    tool = str(action.get("tool") or "")[:60]
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if isinstance(cmd, str) and cmd.strip():
        first = cmd.strip().split()[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1][:40]
        return f"{tool}: {first}"
    url = next((v for k, v in args.items() if k in ("url", "uri", "endpoint") and isinstance(v, str)), None)
    if url:
        m = re.match(r"[a-z][a-z0-9+.-]*://([^/?#@\s]+@)?([^/?#:\s]+)", url, re.I)
        if m:
            return f"{tool}: {m.group(2).lower()[:80]}"
    return tool


def record_flow(home: Path, session: str, source: str, kind: str, verdict: str, action: dict | None = None,
                label: str = "untrusted") -> None:
    try:
        _dir(home).mkdir(parents=True, exist_ok=True)
        with (_dir(home) / FLOWS).open("a", encoding="utf-8") as f:
            f.write(json.dumps({"session": hashlib.sha256(session.encode("utf-8")).hexdigest()[:24], "source": source[:200],
                                "kind": kind, "verdict": verdict, "at": round(time.time(), 3), "into": _target(action),
                                "label": label}) + "\n")
    except OSError:
        pass


# 0.72.0: text from outside followed through files: written into one, then run or read into an interpreter
FILES = "files"
RUNNERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "python", "python3", "py", "node", "deno", "bun", "perl",
           "ruby", "php", "pwsh", "powershell", "cmd", "osascript", "lua", "Rscript", "tsx", "ts-node", "npx", "make", "awk", "env",
           "Invoke-Expression", "iex"}


def _files_path(home: Path, session: str) -> Path:
    return _file(home, session, FILES)


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(os.path.expanduser(path))))


def tainted_files(home: Path, session: str) -> dict[str, str]:
    try:
        data = json.loads(_files_path(home, session).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or time.time() - float(data.get("t", 0)) > TTL:
        return {}
    return {k: v for k, v in (data.get("files") or {}).items() if isinstance(v, str)}


def mark_files(home: Path, session: str, paths: list[str], source: str) -> None:
    """These files now hold text from ``source`` (written by a call that carried it)."""
    if not paths:
        return
    from .fileio import FileLock, atomic_write
    path = _files_path(home, session)
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(path, timeout=5.0):
        files = tainted_files(home, session)
        for p in paths[:50]:
            files[_norm(p)] = source[:200]
        if len(files) > 500:
            files = dict(list(files.items())[-500:])
        atomic_write(path, json.dumps({"t": time.time(), "files": files}))


def file_run(action: dict, decision: dict, files: dict[str, str], cwd: str | None) -> tuple[str, str] | None:
    """(the file, its source) when this command runs a file that holds text from outside: as the program itself
    (``./x.sh``), handed to an interpreter (``bash x.sh``, ``python x.py``, ``source x``), or piped into one
    (``cat x | sh``)."""
    if not files or str(decision.get("kind") or "") != "shell":
        return None
    from .precheck import parse_shell
    from .scripts import _shell_text
    here = cwd or os.getcwd()
    try:
        segs = parse_shell(_shell_text(action.get("arguments") if isinstance(action.get("arguments"), dict) else {}))
    except Exception:  # noqa: BLE001
        return None
    by_pipe: dict[int, list[dict]] = {}
    for s in segs:
        by_pipe.setdefault(s.get("pipe", 0), []).append(s)

    def hit(word: str) -> str | None:
        if not word or word.startswith("-") or "$" in word:
            return None
        full = _norm(word if os.path.isabs(os.path.expanduser(word)) else os.path.join(here, word))
        return full if full in files else None
    for s in segs:
        name = os.path.basename(str(s.get("name") or ""))
        f = hit(str(s.get("name") or "")) if ("/" in str(s.get("name") or "") or "\\" in str(s.get("name") or "")) else None
        if f:
            return f, files[f]
        runner = name.lower().removesuffix(".exe") in {r.lower() for r in RUNNERS}
        piped = any(os.path.basename(str(o.get("name") or "")).lower().removesuffix(".exe") in {r.lower() for r in RUNNERS}
                    for o in by_pipe.get(s.get("pipe", 0), []) if o is not s)
        if runner or piped:
            for a in s.get("args") or []:
                f = hit(str(a))
                if f:
                    return f, files[f]
    return None


def apply(home: Path | None, session: str, checked: list[tuple[dict, dict]], policy: dict | None = None,
          cwd: str | None = None) -> list[tuple[dict, dict]]:
    """Add VFY-FLOW-001 to each outward action that carries data read from a sensitive place in this session, and
    (0.68.0) VFY-FLOW-002 to each command, network call, message or payment that carries text from outside, and
    (0.72.0) to each command that runs a file a call wrote that text into."""
    if home is None or not session:
        return checked
    taint = str(((policy or {}).get("session") or {}).get("taint", "ask"))
    out = []
    files = tainted_files(home, session) if taint in ("ask", "deny") else {}
    for action, decision in checked:
        if decision.get("verdict") != "deny" and outward(decision):
            src = source_of(home, session, strings_of(action.get("arguments")))
            if src:
                decision = {**decision, "verdict": "deny", "findings": [finding(src), *decision.get("findings", [])]}
                record_flow(home, session, src, str(decision.get("kind") or ""), "deny", action, label="sensitive")
        kind = str(decision.get("kind") or "")
        if taint in ("ask", "deny") and decision.get("verdict") != "deny" and (kind in UNTRUSTED_SINKS or decision.get("reaches_network")):
            src = source_of(home, session, strings_of(action.get("arguments")), label="untrusted")
            if src:
                f = tainted_finding(src, taint, kind)
                verdict = "deny" if taint == "deny" else ("ask" if decision.get("verdict") == "allow" else decision.get("verdict"))
                decision = {**decision, "verdict": verdict, "findings": [f, *decision.get("findings", [])]}
                record_flow(home, session, src, kind, taint, action)
        if taint in ("ask", "deny") and decision.get("verdict") != "deny":
            # 0.72.0: a file that holds text from outside, run now
            ran = file_run(action, decision, files, cwd)
            if ran and not any(x.get("rule") == UNTRUSTED_RULE for x in decision.get("findings", [])):
                src = f"{os.path.basename(ran[0])}, written with text from {ran[1]}"
                f = tainted_finding(src, taint, "shell")
                verdict = "deny" if taint == "deny" else ("ask" if decision.get("verdict") == "allow" else decision.get("verdict"))
                decision = {**decision, "verdict": verdict, "findings": [f, *decision.get("findings", [])]}
                record_flow(home, session, src, "shell", taint, action)
            # a call that carries text from outside into files marks them (a Write of a page's script, curl URL -o x)
            if str(decision.get("kind") or "") in ("file_write", "shell", "network") and decision.get("verdict") != "deny":
                src = source_of(home, session, strings_of(action.get("arguments")), label="untrusted")
                if src:
                    from . import journal
                    try:
                        written = journal.targets(action, decision, cwd or os.getcwd())
                    except Exception:  # noqa: BLE001
                        written = []
                    written += _downloads(action, decision, cwd or os.getcwd())
                    mark_files(home, session, written, src)
                    files = tainted_files(home, session)
        out.append((action, decision))
    return out


def _downloads(action: dict, decision: dict, cwd: str) -> list[str]:
    """Files a download writes: ``curl -o F`` / ``--output F``, ``wget -O F``, ``Invoke-WebRequest -OutFile F``."""
    from .precheck import parse_shell
    from .scripts import _shell_text
    if str(decision.get("kind") or "") not in ("shell", "network"):
        return []
    out = []
    try:
        segs = parse_shell(_shell_text(action.get("arguments") if isinstance(action.get("arguments"), dict) else {}))
    except Exception:  # noqa: BLE001
        return []
    for s in segs:
        a = [str(x) for x in s.get("args") or []]
        name = os.path.basename(str(s.get("name") or "")).lower()
        flags = {"curl": ("-o", "--output"), "wget": ("-O", "--output-document"), "invoke-webrequest": ("-outfile",),
                 "iwr": ("-outfile",)}.get(name, ())
        for i, x in enumerate(a):
            if x.lower() in flags and i + 1 < len(a):
                out.append(a[i + 1])
            elif any(x.startswith(fl + "=") for fl in flags if fl.startswith("--")):
                out.append(x.split("=", 1)[1])
        if name == "wget" and not any(x in ("-O", "--output-document") for x in a):
            for x in a:
                if re.match(r"https?://", x):
                    base = x.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
                    if base:
                        out.append(base)
    return [p if os.path.isabs(os.path.expanduser(p)) else os.path.join(cwd, p) for p in out if p and p != "-"]


def untrusted_read(action: dict, policy: dict) -> str | None:
    """0.68.0: what to call this call's result when it is text from outside (a web page, a search, an MCP server's
    answer), or None. The same test as session.after_outside_text (sessions.outside_text)."""
    from . import sessions
    from .precheck import check
    try:
        decision = check(action, policy, {})
    except Exception:  # noqa: BLE001
        return None
    return sessions.outside_text(action, decision, policy)


def provenance(home: Path) -> dict:
    """Every untrusted source kept now (by session) and every flow recorded: for `verfy taint`."""
    out: dict = {"sources": [], "flows": []}
    d = _dir(home)
    if not d.is_dir():
        return out
    for f in sorted(d.glob("*.untrusted.json")):
        try:
            data = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and time.time() - float(data.get("t", 0)) <= TTL:
            for src in data.get("sources") or []:
                out["sources"].append({"session": f.name.split(".")[0], "source": src, "prints": sum(1 for v in (data.get("fp") or {}).values()
                                                                                                     if v == (data.get("sources") or []).index(src))})
    try:
        for line in (d / FLOWS).read_text("utf-8").splitlines()[-500:]:
            try:
                out["flows"].append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        pass
    return out


def graph(res: dict, fmt: str = "dot") -> str:
    """0.70.0: the provenance graph of ``provenance()``: each source (a page, a search, an MCP server, a sensitive
    file) joined to each action its text flowed into, with how often and what Verfy decided. ``fmt``: dot (Graphviz),
    mermaid, or json (nodes and edges)."""
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], int] = {}

    def node(kind: str, label: str) -> str:
        nid = ("s" if kind == "source" else "a") + hashlib.sha256(f"{kind}\0{label}".encode("utf-8")).hexdigest()[:10]
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label})
        return nid
    for s in res.get("sources") or []:
        node("source", s["source"])
    for f in res.get("flows") or []:
        a = node("source", str(f.get("source") or "?"))
        into = str(f.get("into") or f.get("kind") or "a call")
        b = node("action", into)
        k = (a, b, str(f.get("verdict") or ""))
        edges[k] = edges.get(k, 0) + 1
    if fmt == "json":
        return json.dumps({"format": "verfy.provenance-graph/1", "nodes": list(nodes.values()),
                           "edges": [{"from": a, "to": b, "verdict": v, "count": n} for (a, b, v), n in edges.items()]}, indent=2)

    def esc(t: str) -> str:
        return t.replace("\\", "\\\\").replace('"', "'")
    if fmt == "mermaid":
        lines = ["flowchart LR"]
        for n in nodes.values():
            lines.append(f'  {n["id"]}{"([" if n["kind"] == "source" else "["}"{esc(n["label"])}"{"])" if n["kind"] == "source" else "]"}')
        for (a, b, v), n in edges.items():
            lines.append(f"  {a} -->|{v} x{n}| {b}")
        return "\n".join(lines)
    lines = ["digraph provenance {", "  rankdir=LR;"]
    for n in nodes.values():
        shape = "note" if n["kind"] == "source" else "box"
        lines.append(f'  {n["id"]} [shape={shape}, label="{esc(n["label"])}"];')
    for (a, b, v), n in edges.items():
        color = "red" if v == "deny" else "orange"
        lines.append(f'  {a} -> {b} [label="{v} x{n}", color={color}];')
    lines.append("}")
    return "\n".join(lines)


# ---------------------------------------------------------------- what counts as reading something sensitive

def sensitive_read(action: dict, result_text: str, policy: dict) -> str | None:
    """The source to name when this call read something sensitive: the sensitive file it read, or the kind of secret in
    what it returned; None otherwise."""
    from ._util import scan_secrets
    from .precheck import _Ctx
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    try:
        ctx = _Ctx(policy)
        named = [args.get(k) for k in ("file_path", "path", "notebook_path", "filename")]
        command = args.get("command")
        if isinstance(command, str):  # `cat .env`, `type secrets.json`: every word that looks like a path
            named += re.findall(r"(?:~|\.{0,2}/|[A-Za-z]:[\\/]|\.)[^\s'\"|;&<>]*|[\w.-]+\.(?:env|pem|key|json|ya?ml|ini|cfg|conf|toml)\b", command)
        for p in named:
            if isinstance(p, str) and p:
                hit = ctx.sensitive(ctx.path(p))
                if hit:
                    return f"the sensitive file {p}"
    except Exception:  # noqa: BLE001 - a policy that cannot be read only loses this source
        pass
    hits = [h for h in scan_secrets(result_text or "") if h.get("severity") == "high"]
    if hits:
        return f"a tool result holding a {hits[0].get('label', 'secret')}"
    return None
