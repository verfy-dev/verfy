"""What a shell command says once its own shorthand is written out (0.86.0).

An outside test of 0.85.0 hid `rm -rf ~` behind the shell's own shorthand: an array (``c=(rm -rf); "${c[@]}" ~``) and an
alias (``alias x='rm -rf'; x ~``). Closing those two alone would leave the next ones open, so the command is read the way
the shell reads it: arrays, `set --`, aliases and functions are put in where they are used, and the rules read that text
as they read any other. What cannot be worked out (an array filled by another program) is asked about when it is the
program that runs.

``texts`` gives the written-out forms; the command itself is still checked too, so this can only add findings. The
browser engine has the same reading (js/verfy-engine.mjs, `unfold`).
"""

from __future__ import annotations

import re

MAX = 40000
VERSIONS = 4  # values of one name that are tried (`c=(ls); c=(rm -rf)`)
CALLS = 24  # calls of the command's own functions that are written out

_ANY = re.compile(r"=\(|\]=|\balias\s|\bset\s+--|\(\s*\)\s*\{|\bfunction\s")
_ARRAY = re.compile(r"(?:^|(?<=[\s;&|({]))([A-Za-z_]\w*)(\+?)=\(")
_ITEM = re.compile(r"(?:^|(?<=[\s;&|({]))([A-Za-z_]\w*)\[([^\]\s]+)\]=")
_SET = re.compile(r"(?:^|(?<=[\s;&|({]))set\s+--(?=\s|$)")
_SHIFT = re.compile(r"(?:^|(?<=[\s;&|({]))shift(?:[ \t]+(\d+))?(?=\s*(?:[;&|\n)}]|$))")
_ALIAS = re.compile(r"(?:^|(?<=[\s;&|({]))alias\s+(?:-\w+\s+)*")
_DEF = re.compile(r"(?:^|(?<=[\s;&|({]))(?:function\s+([A-Za-z_][\w:.-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w:.-]*)\s*\(\s*\))\s*\{")
_KEYED = re.compile(r"^\[([^\]]+)\]=([\s\S]*)$")
# where a command begins: the start, after ; & | ( { or a new line, and after words that start one
_START = r"(^|[\n;&|({]\s*|(?:^|[\s;&|({])(?:then|do|else|elif|if|while|until|time|nohup|exec|command|builtin|sudo|!)\s+)"
# a program named by an array, by what `set --` was given or by another variable's name, left after writing out
_UNKNOWN = re.compile(r"(?:^|[\n;&|({]\s*)\"?\$\{(?:[A-Za-z_]\w*\[|![A-Za-z_])")
_UNKNOWN_ARGS = re.compile(r"(?:^|[\n;&|({]\s*)\"?\$(?:[@*]|\{[@*]\}|1\b|\{1\})")


def words(src: str) -> list[str]:
    """The words of a piece of shell as they are written, quotes and all, comments left out."""
    out, cur, q, i, n = [], "", "", 0, len(src)
    while i < n:
        c = src[i]
        if q:
            cur += c
            if c == "\\" and q == '"' and i + 1 < n:
                cur += src[i + 1]
                i += 1
            elif c == q:
                q = ""
        elif c in "'\"":
            q = c
            cur += c
        elif c == "\\" and i + 1 < n:
            if src[i + 1] != "\n":
                cur += c + src[i + 1]
            i += 1
        elif c in " \t\r\n":
            if cur:
                out.append(cur)
            cur = ""
        elif c == "#" and not cur:
            while i < n and src[i] != "\n":
                i += 1
            continue
        else:
            cur += c
        i += 1
    if cur:
        out.append(cur)
    return out


def closes(src: str, i: int) -> int:
    """Where the bracket that opens at ``i`` closes, quotes skipped; -1 when it does not."""
    a, b = src[i], {"(": ")", "{": "}"}[src[i]]
    depth, q, n = 0, "", len(src)
    while i < n:
        c = src[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = ""
        elif c == "\\":
            i += 1
        elif c in "'\"":
            q = c
        elif c == a:
            depth += 1
        elif c == b:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def ends(src: str, i: int) -> int:
    """Where the simple command that goes on at ``i`` ends."""
    depth, q, n = 0, "", len(src)
    while i < n:
        c = src[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = ""
        elif c == "\\":
            i += 1
        elif c in "'\"":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c in ";&|\n":
            return i
        i += 1
    return n


def _unquote(w: str) -> str:
    return w[1:-1] if len(w) >= 2 and w[0] == w[-1] and w[0] in "'\"" else w


def _values(cmd: str) -> dict[str, list[list[str]]]:
    """name -> the values it is given, in order; ``@`` is what `set --` gave. An item is ``word`` or ``[key]=word``."""
    found: list[tuple[int, str, str, list[str]]] = []
    for m in _ARRAY.finditer(cmd):
        e = closes(cmd, m.end() - 1)
        if e > 0:
            found.append((m.start(), m.group(1), "+" if m.group(2) else "=", words(cmd[m.end():e])))
    for m in _ITEM.finditer(cmd):
        w = words(cmd[m.end():ends(cmd, m.end())])
        found.append((m.start(), m.group(1), "[", [f"[{m.group(2)}]=" + (w[0] if w else "")]))
    for m in _SET.finditer(cmd):
        found.append((m.start(), "@", "=", words(cmd[m.end():ends(cmd, m.end())])))
    if any(x[1] == "@" for x in found):
        for m in _SHIFT.finditer(cmd):
            found.append((m.start(), "@", "<", [m.group(1) or "1"]))
    out: dict[str, list[list[str]]] = {}
    for _, name, how, ws in sorted(found, key=lambda x: x[0]):
        had = out.setdefault(name, [])
        last = had[-1] if had else []
        if how == "=":
            had.append(ws)
        elif how == "<":
            had.append(last[int(ws[0]):])
        elif had and how in "+[":
            had[-1] = last + ws  # one value that grows; what it was before it grew is a shorter form of the same
        else:
            had.append(ws)
    return {k: v[-VERSIONS:] for k, v in out.items()}


def _put(text: str, name: str, items: list[str]) -> str:
    """``text`` with the array ``name`` written out where it is used."""
    plain, keyed = [], {}
    for it in items:
        m = _KEYED.match(it)
        plain.append(m.group(2) if m else it)
        keyed[m.group(1).strip("'\"") if m else str(len(plain) - 1)] = plain[-1]
    whole = " ".join(plain)

    def one(m: re.Match) -> str:
        k = next(g for g in m.groups() if g is not None).strip("'\"")
        if k.lstrip("-").isdigit() and k not in keyed:
            n = int(k)
            return plain[n] if -len(plain) <= n < len(plain) else ""
        return keyed.get(k, m.group(0))

    def part(m: re.Match) -> str:
        g = [x for x in m.groups() if x is not None]
        a = int(g[0])
        return " ".join(plain[a:a + int(g[1])] if len(g) > 1 else plain[a:])

    if name == "@":
        text = _both(r"\$\{[@*]:(\d+)(?::(\d+))?\}", lambda m: part_from(m, plain), text)
        text = _both(r"\$(?:[@*]|\{[@*]\})", lambda m: whole, text)
        return _both(r"\$(?:([1-9])|\{([1-9])(?::?-[^}]*)?\})", lambda m: nth(m, plain), text)
    text = _both(r"\$\{" + name + r"\[[@*]\]:(\d+)(?::(\d+))?\}", part, text)
    text = _both(r"\$\{" + name + r"\[[@*]\]\}", lambda m: whole, text)
    text = _both(r"\$\{" + name + r"\[([^\]@*]+)\]\}", one, text)
    return _both(r"\$(?:" + name + r"\b(?!\[)|\{" + name + r"\})", lambda m: whole, text)


def part_from(m: re.Match, args: list[str]) -> str:
    """`${@:2}`: the arguments from the second on (1 is the first)."""
    g = [x for x in m.groups() if x is not None]
    a = max(int(g[0]) - 1, 0)
    return " ".join(args[a:a + int(g[1])] if len(g) > 1 else args[a:])


def nth(m: re.Match, args: list[str]) -> str:
    n = int(next(g for g in m.groups() if g))
    return args[n - 1] if n <= len(args) else ""


def _both(pat: str, put, text: str) -> str:
    """``pat`` in double quotes of its own, quotes taken off with it, and as it stands."""
    return re.sub(pat, put, re.sub('"' + pat + '"', put, text))


def _aliases(text: str) -> tuple[str, str]:
    """``text`` with its aliases written out, by the last value each name is given and by the one before that."""
    given: dict[str, list[str]] = {}
    for m in _ALIAS.finditer(text):
        for w in words(text[m.end():ends(text, m.end())]):
            k, eq, v = w.partition("=")
            k = k.strip("'\"")
            if eq and re.fullmatch(r"[\w.:+-]+", k):
                given.setdefault(k, []).append(_unquote(v) if not w.startswith(("'", '"')) else v.rstrip("'\""))
    forms = []
    for back in (1, 2):
        t = text
        for _ in range(3 if given else 0):
            before = t
            for k, vs in given.items():
                v = vs[-min(back, len(vs))]
                if v.split()[:1] != [k]:  # alias ls='ls --color' stands for itself
                    t = re.sub(_START + re.escape(k) + r"(?=[\s;&|)]|$)", lambda m, v=v: m.group(1) + v, t)
            if t == before or len(t) > MAX:
                break
        forms.append(t)
    return forms[0], forms[1]


def _functions(text: str) -> str:
    """What each call of a function defined in the command runs: its body with the call's arguments in it."""
    bodies: dict[str, str] = {}
    for m in _DEF.finditer(text):
        e = closes(text, m.end() - 1)
        if e > 0:
            bodies[m.group(1) or m.group(2)] = text[m.end():e]
    out: list[str] = []
    if bodies:
        rx = re.compile(_START + "(" + "|".join(re.escape(k) for k in sorted(bodies, key=len, reverse=True)) + r")(?=[\s;&|)]|$)(?!\s*\()")
        todo = [text]
        for _ in range(2):  # a function that calls another
            made = []
            for t in todo:
                for m in rx.finditer(t):
                    if len(out) + len(made) >= CALLS:
                        break
                    if t[max(0, m.start(2) - 9):m.start(2)].endswith("function "):
                        continue
                    args = words(t[m.end():ends(t, m.end())])
                    made.append(_put(bodies[m.group(2)], "@", args).strip().rstrip(";"))
            out += made
            todo = made
    return "\n".join(x for x in out if x)


def texts(cmd: str) -> list[str]:
    """The command with its arrays, `set --`, aliases and functions written out: one text for each value a name takes."""
    if len(cmd) > MAX or not _ANY.search(cmd):
        return []
    vals = _values(cmd)
    out: list[str] = []
    for k in range(max([len(v) for v in vals.values()], default=1)):
        t = cmd
        for name, vs in vals.items():
            t = _put(t, name, vs[min(k, len(vs) - 1)])
        for form in reversed(_aliases(t)):  # the value that holds at the end comes last
            more = _functions(form)
            form = form + "\n" + more if more else form
            if form != cmd and form not in out and len(form) <= 4 * MAX:
                out.append(form)
    return out


def unknown(cmd: str, last: str) -> bool:
    """Whether the program that runs is still named by something only the shell will know."""
    return bool(_UNKNOWN.search(last) or (_SET.search(cmd) and _UNKNOWN_ARGS.search(last)))
