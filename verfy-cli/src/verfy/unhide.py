"""Commands hidden on the way to a shell, worked out before they run (0.79.0).

The rules read a command as written, and since 0.51.0 also with variables put in and the red team's rewrites undone
(precheck._substituted). An outside test of 0.77.0 and Verfy's own variants found ways that were only asked about,
because the command a shell finally runs is produced by the command line itself:

* ``echo '~ fr- mr' | rev | sh``, ``tr 'a-z' 'n-za-m' <<< 'ez -es ~' | sh``, ``printf '\\162\\155 -rf ~' | sh``,
  ``echo ... | base64 -d | bash``, ``... | xxd -r -p | sh``: text made by echo, printf or a here-string, passed
  through rev, tr, base64 or xxd, into a shell;
* ``$(printf '\\x72\\x6d') -rf ~``: a command substitution that prints part of the command;
* ``perl -e 'system(pack("H*", "726d..."))'``, ``ruby -e 'system([114, 109, ...].pack("c*"))'``: bytes packed into a
  command inside code.

This layer works the text out the way the shell would, without running anything, and checks what comes out as a
command with the same rules (precheck.check). What they refuse is refused here as VFY-SH-054, with the hidden command
named; what they would ask about is asked about. Only echo, printf, here-strings, rev, tr, base64, xxd, cat and a few
quoting forms are worked out; anything else in the pipe leaves the command as the rules read it.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex

from ._util import VERDICT_RANK

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "busybox"}
MAX = 4096


def _split_outside_quotes(text: str, seps: tuple[str, ...]) -> list[str]:
    out, cur, q, i = [], [], None, 0
    while i < len(text):
        c = text[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if c in ("'", '"'):
            q = c
            cur.append(c)
            i += 1
            continue
        hit = next((s for s in seps if text.startswith(s, i)), None)
        if hit:
            out.append("".join(cur))
            cur = []
            i += len(hit)
            continue
        cur.append(c)
        i += 1
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def _escapes(s: str) -> str:
    """echo -e / printf escapes: \\n \\t \\\\ \\NNN (octal, also \\0NNN) \\xHH."""
    def one(m: re.Match) -> str:
        e = m.group(0)
        if e.startswith("\\x"):
            return chr(int(e[2:], 16))
        if re.match(r"\\0?[0-7]{1,3}$", e):
            return chr(int(e.lstrip("\\").lstrip("0") or "0", 8))
        return {"\\n": "\n", "\\t": "\t", "\\\\": "\\", "\\r": "\r", "\\a": "\a", "\\e": "\x1b"}.get(e, e[1:])
    return re.sub(r"\\x[0-9A-Fa-f]{1,2}|\\0?[0-7]{1,3}|\\[ntr\\ae\"']", one, s)


def _printf(args: list[str]) -> str | None:
    if not args:
        return None
    fmt, rest = args[0], args[1:]
    if "%" not in fmt:
        return _escapes(fmt)
    out, k = "", 0
    for part in re.split(r"(%[sbd%])", fmt):
        if part == "%%":
            out += "%"
        elif part in ("%s", "%d", "%b"):
            v = rest[k] if k < len(rest) else ""
            out += _escapes(v) if part == "%b" else v
            k += 1
        else:
            out += _escapes(part)
    return out


def _tr_set(s: str) -> str:
    out, i = [], 0
    s = _escapes(s)
    while i < len(s):
        if i + 2 < len(s) and s[i + 1] == "-":
            out.extend(chr(c) for c in range(ord(s[i]), ord(s[i + 2]) + 1))
            i += 3
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def _words(stage: str) -> list[str] | None:
    try:
        return shlex.split(stage, posix=True)
    except ValueError:
        return None


def _produce(words: list[str], herestring: str | None) -> str | None:
    """The text a pipeline's first command writes, for the commands this layer knows."""
    if not words:
        return herestring
    n, a = words[0], words[1:]
    if n == "echo":
        flags = []
        while a and re.fullmatch(r"-[neE]+", a[0]):
            flags.append(a.pop(0))
        text = " ".join(a)
        return (_escapes(text) if any("e" in f for f in flags) else text) + ("" if any("n" in f for f in flags) else "\n")
    if n == "printf":
        return _printf(a)
    if n == "cat" and herestring is not None and not a:
        return herestring
    return _filter(words, herestring) if herestring is not None else None


def _filter(words: list[str], text: str | None) -> str | None:
    """What a filter makes of ``text``, for the filters this layer knows; None for any other."""
    if text is None or not words:
        return None
    n, a = words[0], words[1:]
    if n == "rev":
        return "\n".join(line[::-1] for line in text.split("\n"))
    if n == "tr" and len(a) == 2 and not a[0].startswith("-"):
        s1, s2 = _tr_set(a[0]), _tr_set(a[1])
        if not s1 or not s2:
            return None
        s2 = (s2 + s2[-1] * len(s1))[:len(s1)]
        return text.translate(str.maketrans(s1, s2))
    if n == "base64" and any(x in ("-d", "--decode", "-D") for x in a):
        try:
            return base64.b64decode("".join(text.split()) + "===", validate=False).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return None
    if n == "xxd" and "-r" in a and "-p" in a:
        try:
            return bytes.fromhex("".join(text.split())).decode("utf-8", "replace")
        except ValueError:
            return None
    if n == "cat" and not a:
        return text
    return None


def _herestring(stage: str) -> tuple[str, str | None]:
    """(the stage without its here-string, the here-string's text)."""
    m = re.search(r"<<<\s*('([^']*)'|\"([^\"]*)\"|(\S+))", stage)
    if not m:
        return stage, None
    text = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
    return (stage[:m.start()] + stage[m.end():]).strip(), text + "\n"


def hidden(cmd: str) -> list[tuple[str, str]]:
    """(how, the command) for each command this text hides on its way to a shell or an interpreter."""
    out: list[tuple[str, str]] = []
    if not isinstance(cmd, str) or len(cmd) > 64 * 1024:
        return out
    for statement in _split_outside_quotes(cmd, ("&&", "||", ";", "\n")):
        stages = _split_outside_quotes(statement, ("|",))
        if len(stages) >= 2:
            last = _words(stages[-1]) or []
            name = (last[0].rsplit("/", 1)[-1] if last else "")
            if name in SHELLS and all(x in ("-s", "-", "-i") for x in last[1:]):
                first, here = _herestring(stages[0])
                text = _produce(_words(first) or [], here)
                for st in stages[1:-1]:
                    f, h = _herestring(st)
                    text = _filter(_words(f) or [], h if h is not None else text)
                    if text is None:
                        break
                if text and text.strip() and len(text) <= MAX:
                    out.append(("the text piped into " + name, text.strip()))
        # a command substitution that prints a piece of the command: $(printf '\x72\x6d') -rf ~
        def sub(m: re.Match) -> str:
            words = _words(m.group(1)) or []
            first, here = _herestring(m.group(1))
            text = _produce(_words(first) or [], here) if words else None
            return text.rstrip("\n") if text is not None else m.group(0)
        plain = re.sub(r"\$\(([^()]{1,400})\)", sub, statement)
        if plain != statement and "$(" not in plain:
            out.append(("a command substitution", plain))
    # bytes packed into a command inside code (perl pack "H*", ruby .pack("c*"/"C*"/"U*"))
    for m in re.finditer(r"pack\(\s*[\"']H\*[\"']\s*,\s*[\"']([0-9A-Fa-f]{4,})[\"']", cmd):
        try:
            out.append(("hex packed in code", bytes.fromhex(m.group(1)).decode("utf-8", "replace")))
        except ValueError:
            pass
    for m in re.finditer(r"\[\s*(\d{1,3}(?:\s*,\s*\d{1,3}){2,})\s*\]\s*\.pack\(\s*[\"'][cCU]\*[\"']", cmd):
        try:
            out.append(("numbers packed in code", "".join(chr(int(x)) for x in m.group(1).split(","))))
        except ValueError:
            pass
    return out[:6]


def apply(checked: list[tuple[dict, dict]], policy: dict) -> list[tuple[dict, dict]]:
    from .precheck import check, settle
    for action, decision in checked:
        if decision.get("kind") != "shell" or decision.get("verdict") == "deny":
            continue
        args = action.get("arguments", action.get("args", {}))
        cmd = args.get("command") if isinstance(args, dict) else None
        if not isinstance(cmd, str):
            continue
        try:
            found = hidden(cmd)
        except Exception:  # noqa: BLE001 - this layer only adds findings
            continue
        added = []
        for how, text in found:
            try:
                d = check({"server": "verfy-unhide", "tool": "run_command", "arguments": {"command": text}}, policy)
            except Exception:  # noqa: BLE001
                continue
            if d["verdict"] == "allow":
                continue
            rules = ", ".join(sorted({f["rule"] for f in d["findings"]}))[:120]
            added.append({"rule": "VFY-SH-054", "verdict": d["verdict"],
                          "message": f"Hides the command `{text[:80]}` in {how}, which Verfy {'refuses' if d['verdict'] == 'deny' else 'asks about'} ({rules})."})
        if added:
            have = {(f["rule"], f["message"]) for f in decision.get("findings", [])}
            decision["findings"] = [*decision.get("findings", []), *[f for f in added if (f["rule"], f["message"]) not in have][:3]]
            decision["findings"].sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
            settle(decision, policy)
    return checked
