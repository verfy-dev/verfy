"""Verfy checks its own files each time the hook starts (0.78.0).

An outside test of 0.77.0 changed Verfy's installed code with a command whose target it worked out while running
(``find ... -exec truncate``), and the hook then failed on every call; Claude Code does not count a failed hook as a
refusal, so the next ``rm -rf ~`` went through. Two answers, both here and in the hook command:

* the hook command ends in ``|| exit 2`` (agents.launcher), so a hook that cannot run refuses the call;
* before the hook reads the call, its own files are compared with what was installed, and when one differs every tool
  call is refused (exit 2), with the file named.

What the files are compared with:

* **the administrator's copy** (``sudo verfy setup --system --write``, syscopy.py): ``verfy-manifest.json`` next to
  the copy, written by the administrator, with each file's SHA-256, size and time. The copy and its manifest belong to
  the administrator, so an agent running as the person can change neither; this check is the second lock.
* **an ordinary install** (pip, pipx, uv): pip's ``RECORD`` in ``verfy-<version>.dist-info``, which holds the SHA-256
  of every file the wheel put there. Both are files the person's account can write, so code that changes a file and
  its line in RECORD together, or a compiled ``.pyc`` whose header still matches, is not seen: this check stops the
  ways that break or change Verfy by accident or in part, and the administrator's copy is the answer to the rest.
* a developer's checkout (a ``.git`` above it), an editable install and the standalone build without a copy are not
  checked here; the standalone build's code is inside its program, which ``verfy self-verify`` checks.

Hashing every file takes tens of milliseconds, so the size and times of each file are kept from the last full check
(``integrity.cache`` in Verfy's folder, or none for the administrator's copy, whose manifest holds them) and the files
are hashed again only when one of them changed. This module imports only what Python has loaded already.
"""

from __future__ import annotations

import os
import sys

MANIFEST = "verfy-manifest.json"
CACHE = "integrity.cache"
# 0.79.0: a file changed in the last two seconds is not taken from the cache: a second change within the same tick of
# the clock would keep its times. (Hashing some files on every call on Windows, where a file's owner can set its time
# back, was tried and left out: an agent that can write Verfy's files can change this check too, and the check cost
# ~9 ms a call; the administrator's copy is what holds against that, see docs/SECURITY_LIMITATIONS.md.)
FRESH_NS = 2_000_000_000


def _sha256():
    try:
        from _sha2 import sha256  # built in to CPython 3.12+, no OpenSSL to load
    except ImportError:
        from hashlib import sha256
    return sha256


def _b64url(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _stamp(st: os.stat_result) -> str:
    # the change time cannot be set back by the file's owner on Linux and macOS; Windows has no such time
    ctime = getattr(st, "st_ctime_ns", 0) if os.name != "nt" else 0
    return f"{st.st_size}:{st.st_mtime_ns}:{ctime}"


def where() -> tuple[str, str, str] | None:
    """(kind, root, list file): "copy" with the administrator's manifest, "record" with pip's RECORD, or None when
    this Verfy is not checked here (see the module's notes)."""
    if getattr(sys, "frozen", False):
        base = os.path.dirname(os.path.abspath(sys.executable))
        m = os.path.join(base, MANIFEST)
        return ("copy", base, m) if os.path.isfile(m) else None
    pkg = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(pkg)
    m = os.path.join(parent, MANIFEST)
    if os.path.isfile(m):
        return "copy", parent, m
    up = pkg
    for _ in range(4):
        up = os.path.dirname(up)
        if os.path.exists(os.path.join(up, ".git")):
            return None  # a developer's checkout, changed on purpose
    from . import __version__
    rec = os.path.join(parent, f"verfy-{__version__}.dist-info", "RECORD")
    return ("record", parent, rec) if os.path.isfile(rec) else None


def entries(kind: str, listing: str) -> list[tuple[str, str, int, str | None]]:
    """(path relative to the root, expected digest as written in the list, size, the time the administrator's copy
    was made, as a string, or None) for each file to check."""
    out = []
    with open(listing, "rb") as f:
        raw = f.read().decode("utf-8")
    if kind == "copy":
        import json
        data = json.loads(raw)
        for rel, d in sorted((data.get("files") or {}).items()):
            out.append((rel, "sha256=" + str(d["sha256"]), int(d["size"]), str(d.get("mtime_ns"))))
        return out
    for line in raw.splitlines():
        parts = line.rsplit(",", 2)
        if len(parts) != 3:
            continue
        rel, digest, size = parts
        rel = rel.strip('"')
        if not rel.startswith("verfy/") or "__pycache__" in rel or not digest.startswith("sha256="):
            continue
        out.append((rel, digest, int(size or 0), None))
    return out


def _digest_ok(path: str, digest: str, kind: str) -> bool:
    h = _sha256()()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    want = digest.split("=", 1)[1]
    return (h.hexdigest() == want) if kind == "copy" else (_b64url(h.digest()) == want)


def _cache_path() -> str | None:
    try:
        from .sysroot import locked_home
        home = locked_home()
    except Exception:  # noqa: BLE001
        home = None
    home = home or os.environ.get("VERFY_HOME") or os.path.join(os.path.expanduser("~"), ".verfy")
    return os.path.join(home, CACHE)


def problem(found: tuple[str, str, str] | None = None) -> str | None:
    """None when Verfy's files are as installed (or not checked here); else what differs, in a few words."""
    try:
        found = found or where()
    except Exception as e:  # noqa: BLE001 - a check that cannot run is a failure, not a pass
        return f"Verfy could not find what it was installed with ({type(e).__name__})"
    if found is None:
        return None
    kind, root, listing = found
    try:
        listed = entries(kind, listing)
        lst = os.stat(listing)
    except (OSError, ValueError, KeyError) as e:
        return f"Verfy could not read {os.path.basename(listing)} ({type(e).__name__})"
    if not listed:
        return f"{os.path.basename(listing)} lists none of Verfy's files"
    head = f"#{kind}\t{listing}\t{_stamp(lst)}"
    cache = _cache_path() if kind == "record" else None
    known: dict[str, str] = {}
    if cache:
        try:
            with open(cache, encoding="utf-8") as f:
                lines = f.read().splitlines()
            if lines and lines[0] == head:
                for ln in lines[1:]:
                    rel, _, stamp = ln.partition("\t")
                    known[rel] = stamp
        except OSError:
            pass
    stamps: dict[str, str] = {}
    import time
    now = time.time_ns()
    for rel, digest, size, made in listed:
        path = os.path.join(root, *rel.split("/"))
        try:
            st = os.stat(path)
        except OSError:
            return f"its own file {rel} is missing"
        if size and st.st_size != size:
            return f"its own file {rel} is not as installed (another size)"
        stamp = _stamp(st)
        fresh = now - max(st.st_mtime_ns, getattr(st, "st_ctime_ns", 0) if os.name != "nt" else 0) < FRESH_NS
        stamps[rel] = "fresh" if fresh else stamp
        if made is not None and made == str(st.st_mtime_ns):
            continue  # as the administrator left it
        if known.get(rel) == stamp and not fresh:
            continue
        try:
            if not _digest_ok(path, digest, kind):
                return f"its own file {rel} is not as installed (another SHA-256)"
        except OSError:
            return f"its own file {rel} cannot be read"
    if cache and stamps != known:
        try:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            tmp = cache + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(head + "\n" + "".join(f"{k}\t{v}\n" for k, v in sorted(stamps.items())))
            os.replace(tmp, cache)
        except OSError:
            pass  # the next call hashes again
    return None


def refusal(event: str, what: str, kind: str | None = None, out=None) -> int:
    """Refuse the tool call the hook was asked about, because Verfy's own files changed or the hook failed. Exit code
    2: Claude Code, Codex, Gemini CLI and Windsurf block on it; the JSON answer says the same to an agent that reads it."""
    if kind == "copy":
        again = "an administrator runs `sudo verfy setup --system --write` (Windows: in an administrator terminal) again"
    else:
        again = "Verfy is installed again: `pip install --force-reinstall verfy` (or `verfy update`), then `verfy self-verify`"
    if what.startswith("the hook failed"):
        reason = (f"Verfy refused this call because its hook could not decide ({what[len('the hook failed: '):]}). "
                  "Run `verfy doctor` to see why.")
    elif what.startswith(("Verfy did not decide", "the hook's answer")):
        reason = f"Verfy refused this call: {what}. Try again; if it keeps happening, run `verfy doctor`."
    else:
        reason = (f"Verfy refused this call: {what}. Every tool call is refused until {again}. "
                  "If you changed Verfy's files yourself, that is why.")
    import json
    out = out or sys.stdout
    # 0.83.0: each agent's own way to say no, so the refusal is read wherever the exit code is not (exit 2 as well)
    body = {
        "pre-tool-use": {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}},
        "codex": {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}},
        "qwen": {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}},
        "droid": {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}},
        "augment": {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}},
        "cursor": {"permission": "deny", "continue": False, "userMessage": reason, "agentMessage": reason},
        "gemini": {"decision": "deny", "reason": reason, "systemMessage": reason},
        "copilot": {"permissionDecision": "deny", "permissionDecisionReason": reason},
        "devin": {"decision": "block", "reason": reason},
        "opencode": {"decision": "deny", "reason": reason},
        "cline": {"decision": "deny", "reason": reason},
        # Kiro: the exit code and stderr only; stdout would be added to the agent's context
    }.get(event)
    if body is not None:
        out.write(json.dumps(body) + "\n")
    out.flush()
    sys.stderr.write(reason + "\n")
    sys.stderr.flush()
    return 2
