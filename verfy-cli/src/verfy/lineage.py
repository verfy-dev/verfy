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
"""

from __future__ import annotations

import hashlib
import hmac
import json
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


def prints(salt: bytes, text: str, *, every_piece: bool = False) -> set[str]:
    """The salted fingerprints of a text. Outgoing text uses every piece, so a copy is found wherever it starts."""
    out = {_h(salt, "t:" + t) for t in tokens(text)}
    if every_piece:
        t = _norm(text)[:MAX_TEXT]
        out |= {_h(salt, "p:" + t[i:i + K]) for i in range(max(0, len(t) - K + 1))}
    else:
        out |= {_h(salt, "p:" + p) for p in pieces(text)}
    return out


def _file(home: Path, session: str) -> Path:
    return _dir(home) / (hashlib.sha256(session.encode("utf-8")).hexdigest()[:24] + ".json")


def remember(home: Path, session: str, text: str, source: str) -> int:
    """Keep the fingerprints of sensitive ``text`` read in ``session``; the number kept."""
    if not session or not isinstance(text, str) or not text.strip():
        return 0
    from .fileio import FileLock, atomic_write
    salt = _salt(home)
    new = prints(salt, text)
    if not new:
        return 0
    path = _file(home, session)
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


def source_of(home: Path, session: str, texts: Iterable[str]) -> str | None:
    """Where the first sensitive data found in ``texts`` (or in any form they decode to) was read from, or None."""
    path = _file(home, session) if session else None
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
            for f in prints(salt, form, every_piece=True):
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


def apply(home: Path | None, session: str, checked: list[tuple[dict, dict]]) -> list[tuple[dict, dict]]:
    """Add VFY-FLOW-001 to each outward action that carries data read from a sensitive place in this session."""
    if home is None or not session:
        return checked
    out = []
    for action, decision in checked:
        if decision.get("verdict") != "deny" and outward(decision):
            src = source_of(home, session, strings_of(action.get("arguments")))
            if src:
                decision = {**decision, "verdict": "deny", "findings": [finding(src), *decision.get("findings", [])]}
        out.append((action, decision))
    return out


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
