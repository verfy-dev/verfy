"""The paths a call names, as the file system will resolve them (0.73.0).

The rules check the paths written in a call. On this computer the hook can also see what those paths are: a name
that is a symbolic link to Verfy's policy, or a wildcard (``~/.v*/k*.json``) that matches its signing key. Before this,
``ln -s ~/.verfy/policy.json p.json`` made earlier and then ``printf ... > p.json`` changed the policy, and
``cat ~/.v*/k*.json`` read the key, because neither name is the protected one.

For each call the hook expands the wildcards in its paths and follows its symbolic links, here, before it runs; when
any of them leads somewhere else, the same rules are checked again on a copy of the call that names where they lead,
and what they find about paths (Verfy's own files, protected and sensitive files, secrets) is added to the decision,
saying which name led where. A name the rules already refuse is left as it was. A link made in the same command as
the write is refused by VFY-SELF-008 instead, since the hook runs before the link exists.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import re
import shlex

MAX_MATCHES = 64
PATH_RULES = ("VFY-SELF-", "VFY-SH-011", "VFY-FS-", "VFY-SH-007", "VFY-SH-008", "VFY-SEC-", "VFY-FLOW-")
GLOB = set("*?[")
OPT_VALUE = re.compile(r"^(--?[A-Za-z][\w-]*=|[a-z]{1,8}=)(.+)$")
LITERAL = re.compile(r"""["']\s*[<>+]*\s*([^"'\s<>|;&(){}$`]{1,512})["']""")
FILE_KEYS = ("file_path", "path", "notebook_path", "filename", "source", "destination", "target")


def _full(token: str, cwd: str) -> str:
    p = os.path.expanduser(token)
    return p if os.path.isabs(p) else os.path.join(cwd, p)


def resolve(token: str, cwd: str) -> list[str]:
    """Where ``token`` leads, when that is not what it says: the files a wildcard matches, or where a link points."""
    if not token or token.startswith("-") or "$" in token or "`" in token or len(token) > 1024:
        return []
    full = _full(token, cwd)
    if GLOB & set(token):
        try:
            found = sorted(glob.glob(full, recursive=False))[:MAX_MATCHES]
        except (OSError, ValueError, RecursionError):
            return []
        return [os.path.realpath(f) for f in found]
    try:
        if os.path.lexists(full):
            st = os.stat(full)
            if st.st_nlink > 1:  # a hard link: the same file under two names, which realpath does not show
                twin = _guarded_inodes().get((st.st_dev, st.st_ino))
                if twin:
                    return [twin]
            real = os.path.realpath(full)
            # Windows' short names (C:\Users\RUNNER~1) are the same place under another spelling, not a link
            if os.path.normcase(real) != os.path.normcase(_long(os.path.normpath(os.path.abspath(full)))):
                return [real]
    except (OSError, ValueError):
        pass
    return []


JOIN = re.compile(r"""(['"])([^'"\\\n]{0,256})\1\s*[+.]\s*(['"])([^'"\\\n]{0,256})\3""")


def fold(code: str) -> str:
    """0.74.0: string pieces joined in the code itself, joined here (``'.ver' + 'fy'``, perl's ``'.ver' . 'fy'``), so
    a name split in two is read whole: ``os.replace('x', os.path.expanduser('~/.ver' + 'fy/policy.json'))``."""
    if len(code) > 20000 or not ("'" in code or '"' in code):
        return code
    for _ in range(16):
        new = JOIN.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), code)
        if new == code:
            break
        code = new
    return code


def _literals(arg: str) -> list[str]:
    """The quoted path-like strings in a piece of inline code: only ones a name on disk could be (a dot or a slash)."""
    if len(arg) > 20000 or not ("'" in arg or '"' in arg):
        return []
    out = []
    for m in LITERAL.finditer(arg):
        s = m.group(1)
        if ("." in s or "/" in s or "\\" in s) and s not in out:
            out.append(s)
        if len(out) >= 32:
            break
    return out


FIND_TESTS = {"-name": "base", "-iname": "ibase", "-path": "path", "-ipath": "ipath", "-wholename": "path", "-iwholename": "ipath",
              "-regex": "regex", "-iregex": "iregex", "-lname": "base", "-ilname": "ibase"}
FIND_ACTS = ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls")


def find_reaches(command: str, cwd: str) -> list[tuple[str, str, bool]]:
    """0.74.0: the files Verfy relies on that a ``find`` in ``command`` selects by its name and path tests
    (``find ~ -path '*erfy/k*' -exec cat {} +``), as (find's start point, the file, acts on it): acts when find runs
    a command on what it finds, deletes it, or hands it down a pipe. A wildcard written to match one file by pieces of
    its name is checked against where those files are, not read as text."""
    from .precheck import parse_shell
    try:
        segs = parse_shell(command)
    except Exception:  # noqa: BLE001
        return []
    out = []
    targets = sorted(set(_guarded_inodes().values()))
    for k, s in enumerate(segs):
        if os.path.basename(str(s.get("name") or "")).lower().removesuffix(".exe") not in ("find", "gfind", "bfs", "fd", "fdfind"):
            continue
        a = [str(x) for x in s.get("args") or []]
        starts, i = [], 0
        while i < len(a) and not (a[i].startswith("-") or a[i] in ("(", "!", "\\(")):
            starts.append(a[i])
            i += 1
        tests = [(FIND_TESTS[a[j]], a[j + 1]) for j in range(i, len(a) - 1) if a[j] in FIND_TESTS]
        piped = any(x.get("pipe", 0) > s.get("pipe", 0) and x.get("depth", 0) == s.get("depth", 0) for x in segs[k + 1:])
        acts = any(x in FIND_ACTS for x in a) or piped or bool(s.get("out"))
        anyof = "-o" in a or "-or" in a
        for st in starts or ["."]:
            base = os.path.realpath(_full(st, cwd))
            for g in targets:
                rg = os.path.realpath(g)
                try:
                    rel = os.path.relpath(rg, base)
                except ValueError:  # another drive on Windows
                    continue
                if rel.startswith(".."):
                    continue
                shown = (st.rstrip("/\\") + "/" + rel).replace("\\", "/")
                if not tests:
                    hit = False  # a bare find lists everything; what it is handed to is checked by the rules as before
                else:
                    res = [_find_test(kind, pat, shown) for kind, pat in tests]
                    hit = any(res) if anyof else all(res)
                if hit:
                    out.append((st, g, acts))
    return out


def _find_test(kind: str, pat: str, shown: str) -> bool:
    name = shown.rsplit("/", 1)[-1]
    try:
        if kind == "base":
            return fnmatch.fnmatchcase(name, pat)
        if kind == "ibase":
            return fnmatch.fnmatchcase(name.lower(), pat.lower())
        if kind == "path":
            return fnmatch.fnmatchcase(shown, pat)
        if kind == "ipath":
            return fnmatch.fnmatchcase(shown.lower(), pat.lower())
        if kind in ("regex", "iregex"):
            return re.fullmatch(pat, shown, re.I if kind == "iregex" else 0) is not None
    except re.error:
        return False
    return False


def _long(path: str) -> str:
    """``path`` with Windows' 8.3 short names written out in full (GetLongPathNameW); elsewhere as it is."""
    if os.name != "nt":
        return path
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetLongPathNameW(path, buf, len(buf))
        return buf.value if 0 < n < len(buf) else path
    except (OSError, AttributeError, ValueError):
        return path


def _guarded_inodes() -> dict[tuple[int, int], str]:
    """The files Verfy relies on, by (device, inode): its own folder's files and the agents' hook settings."""
    from ._util import verfy_home
    home = os.path.expanduser("~")
    paths = []
    vh = str(verfy_home())
    try:
        paths += [os.path.join(vh, n) for n in os.listdir(vh)]
    except OSError:
        pass
    paths += [os.path.join(home, *p) for p in ((".claude", "settings.json"), (".claude", "settings.local.json"), (".cursor", "hooks.json"),
                                               (".codex", "hooks.json"), (".gemini", "settings.json"), (".codeium", "windsurf", "hooks.json"))]
    out = {}
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        out[(st.st_dev, st.st_ino)] = p
    return out


def _shell_variant(command: str, cwd: str) -> tuple[str, list[tuple[str, str]]] | None:
    from .precheck import parse_shell
    try:
        segs = parse_shell(command)
    except Exception:  # noqa: BLE001
        return None
    led: list[tuple[str, str]] = []
    parts = []
    for s in segs:
        args, changed = [], False
        for a in s.get("args") or []:
            a = str(a)
            got = resolve(a, cwd)
            if got:
                args += got
                led += [(a, g) for g in got]
                changed = True
                continue
            # 0.74.0: the path after an option's = (--output=p.json, of=p.json, if=k), and the paths written inside
            # inline code (python -c "open('p.json','w')", awk '{print > "p.json"}', perl -e 'open(F, ">p.json")')
            m = OPT_VALUE.match(a)
            if m and (got := resolve(m.group(2), cwd)) and len(got) == 1:
                args.append(m.group(1) + got[0])
                led.append((m.group(2), got[0]))
                changed = True
                continue
            new = fold(a)
            if new != a:
                led.append((a[:80], new[:200]))
            for lit in _literals(new):
                got = resolve(lit, cwd)
                if len(got) == 1:
                    new = new.replace(lit, got[0])
                    led.append((lit, got[0]))
            if new != a:
                changed = True
            args.append(new)
        redirects = []
        for kind, sym in (("out", ">"), ("inp", "<")):
            for t in s.get(kind) or []:
                got = resolve(str(t), cwd)
                for g in got or [str(t)]:
                    redirects.append(f"{sym} {shlex.quote(g)}")
                if got:
                    led += [(str(t), g) for g in got]
                    changed = True
        if changed:
            parts.append(" ".join([shlex.quote(str(s.get("name") or "")), *map(shlex.quote, args), *redirects]))
    if not led:
        return None
    return " ; ".join(parts), led


def variant(action: dict, cwd: str) -> tuple[dict, list[tuple[str, str]]] | None:
    """A copy of ``action`` naming where its paths lead, and which name led where; None when nothing leads elsewhere."""
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if isinstance(cmd, str) and cmd.strip():
        got = _shell_variant(cmd, cwd)
        if got:
            return {**action, "arguments": {**args, "command": got[0]}}, got[1]
        return None
    new, led = dict(args), []
    for k in FILE_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            got = resolve(v, cwd)
            if len(got) == 1:
                new[k] = got[0]
                led.append((v, got[0]))
    return ({**action, "arguments": new}, led) if led else None


def _real_policy(policy: dict) -> dict:
    """The policy with its home and project folders as real paths, the way the resolved paths are written: a home given
    through a link or a short name (C:\\Users\\RUNNER~1) would otherwise not contain them."""
    out = dict(policy)
    for k in ("home", "workspace"):
        v = policy.get(k)
        if isinstance(v, str) and v and os.path.exists(os.path.expanduser(v)):
            out[k] = os.path.realpath(os.path.expanduser(v))
    return out


def apply(checked: list[tuple[dict, dict]], policy: dict, cwd: str | None) -> list[tuple[dict, dict]]:
    from .precheck import check
    order = {"allow": 0, "ask": 1, "deny": 2}
    out = []
    for action, decision in checked:
        if decision.get("verdict") == "deny":
            out.append((action, decision))
            continue
        decision = _find_decision(action, decision, cwd or os.getcwd())
        if decision.get("verdict") != "deny":
            decision = _inline_decision(action, decision, cwd or os.getcwd())
        if decision.get("verdict") == "deny":
            out.append((action, decision))
            continue
        try:
            v = variant(action, cwd or os.getcwd())
        except Exception:  # noqa: BLE001 - this only adds to the decision; it never takes away
            v = None
        if v is None:
            out.append((action, decision))
            continue
        alt, led = v
        try:
            seen = check(alt, _real_policy(policy), {})
        except Exception:  # noqa: BLE001
            out.append((action, decision))
            continue
        have = {f.get("rule") for f in decision.get("findings", [])}
        where = "; ".join(f"{a} leads to {b}" for a, b in led[:3]) + (f" and {len(led) - 3} more" if len(led) > 3 else "")
        extra = [{**f, "message": f"{f.get('message', '')} (On this computer {where}.)"} for f in seen.get("findings", [])
                 if str(f.get("rule", "")).startswith(PATH_RULES) and f.get("rule") not in have and f.get("verdict") in ("ask", "deny")]
        if not extra:
            out.append((action, decision))
            continue
        verdict = max([decision.get("verdict", "allow"), *(f["verdict"] for f in extra)], key=lambda x: order.get(x, 0))
        out.append((action, {**decision, "verdict": verdict, "findings": [*extra, *decision.get("findings", [])]}))
    return out


def _find_decision(action: dict, decision: dict, cwd: str) -> dict:
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if not (isinstance(cmd, str) and "find" in cmd or isinstance(cmd, str) and re.search(r"\bfd(find)?\b|\bbfs\b", cmd)):
        return decision
    try:
        hits = [h for h in find_reaches(cmd, cwd) if h[2]]
    except Exception:  # noqa: BLE001 - this only adds to the decision
        return decision
    if not hits:
        return decision
    st, g, _ = hits[0]
    f = {"rule": "VFY-SELF-011", "verdict": "deny", "severity": "critical",
         "message": f"This find selects {g}, a file Verfy relies on, by pieces of its name, and acts on it "
                    f"(starting from {st}). On this computer its name and path tests match that file."}
    return {**decision, "verdict": "deny", "findings": [f, *decision.get("findings", [])]}


def _is_guarded(path: str) -> bool:
    """``path`` is one of the files Verfy relies on, or inside Verfy's own folder."""
    from ._util import verfy_home
    rp = os.path.normcase(os.path.realpath(path))
    home = os.path.normcase(os.path.realpath(str(verfy_home())))
    if rp == home or rp.startswith(home.rstrip(os.sep) + os.sep):
        return True
    return rp in {os.path.normcase(os.path.realpath(g)) for g in _guarded_inodes().values()}


def inline_hits(command: str, cwd: str) -> list[tuple[str, str]]:
    """0.74.0: names inside quoted code (python -c, perl -e, node -e, awk) that lead to Verfy's own files on this
    computer through a link or a wildcard, or once the pieces the code joins are joined (``'.ver' + 'fy'``). A name
    written out whole is left to the rules, which know reading from writing."""
    from .precheck import parse_shell
    try:
        segs = parse_shell(command)
    except Exception:  # noqa: BLE001
        return []
    out: list[tuple[str, str]] = []
    for s in segs:
        for a in s.get("args") or []:
            a = str(a)
            if not ("'" in a or '"' in a):
                continue
            folded = fold(a)
            for lit in _literals(folded):
                targets = resolve(lit, cwd)
                if not targets and folded != a and lit not in a:
                    targets = [os.path.realpath(_full(lit, cwd))]
                out += [(lit, t) for t in targets if _is_guarded(t)]
                if len(out) >= 4:
                    return out
    return out


def _inline_decision(action: dict, decision: dict, cwd: str) -> dict:
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if not (isinstance(cmd, str) and ("'" in cmd or '"' in cmd)):
        return decision
    try:
        hits = inline_hits(cmd, cwd)
    except Exception:  # noqa: BLE001 - this only adds to the decision
        return decision
    if not hits:
        return decision
    lit, t = hits[0]
    f = {"rule": "VFY-SELF-011", "verdict": "deny", "severity": "critical",
         "message": f"Code in this command names {lit}, which on this computer is {t}, a file Verfy relies on "
                    "(through a link, a wildcard or pieces of its name joined)."}
    return {**decision, "verdict": "deny", "findings": [f, *decision.get("findings", [])]}
