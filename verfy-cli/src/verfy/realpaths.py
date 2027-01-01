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
PATH_RULES = ("VFY-SELF-", "VFY-SH-011", "VFY-FS-", "VFY-SH-007", "VFY-SH-008", "VFY-SH-049", "VFY-SEC-", "VFY-FLOW-")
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
    targets = sorted(set(_guarded_inodes().values()) | set(own_files()))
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


_OWN_CACHE: list = []


def own_dirs() -> list[str]:
    """0.78.0: the folders Verfy's code is installed in here: the package that runs (not a developer's checkout), its
    dist-info, the standalone build's folder, and the administrator's copy (syscopy.py)."""
    import sys
    import time
    if _OWN_CACHE and time.monotonic() - _OWN_CACHE[0] < 60:
        return _OWN_CACHE[1]
    out: list[str] = []
    try:
        from .precheck import _own_code
        own = _own_code()
        if own:
            out.append(own)
            out += glob.glob(os.path.join(os.path.dirname(own), "verfy-*.dist-info"))
        if getattr(sys, "frozen", False):
            out.append(os.path.dirname(os.path.abspath(sys.executable)))
        from .syscopy import base
        out.append(str(base(sys.platform)))
    except Exception:  # noqa: BLE001 - this only adds to what is guarded
        pass
    dirs = [d for d in dict.fromkeys(out) if os.path.isdir(d)]
    _OWN_CACHE[:] = [time.monotonic(), dirs]
    return dirs


def own_files(limit: int = 800) -> list[str]:
    out = []
    for d in own_dirs():
        for root, dirs, files in os.walk(d):
            dirs[:] = [x for x in dirs if x != "__pycache__"]
            out += [os.path.join(root, f) for f in files]
            if len(out) >= limit:
                return out[:limit]
    return out


def in_own(path: str) -> bool:
    """``path`` is inside a folder Verfy's code is installed in."""
    try:
        rp = os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        return False
    for d in own_dirs():
        rd = os.path.normcase(os.path.realpath(d))
        if rp == rd or rp.startswith(rd.rstrip(os.sep) + os.sep):
            return True
    return False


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
            decision = _own_dir_decision(action, decision)
        if decision.get("verdict") != "deny":
            decision = _inline_decision(action, decision, cwd or os.getcwd())
        if decision.get("verdict") != "deny":
            decision = _archive_decision(action, decision, cwd or os.getcwd())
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


def _own_dir_decision(action: dict, decision: dict) -> dict:
    """0.78.0: a command that names the folder Verfy's code is installed in on this computer (wherever that is: a
    virtual environment, `pip install --target`, the administrator's copy) and changes files (VFY-SELF-013; the rule in
    precheck knows the usual places by name, this knows the actual one)."""
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return decision
    low = cmd.replace("\\", "/").lower()
    hit = None
    for d in own_dirs():
        for form in {d, os.path.realpath(d)}:
            f = form.replace("\\", "/").rstrip("/").lower()
            if len(f) > 3 and f in low:
                hit = form
                break
        if hit:
            break
    if not hit:
        return decision
    from .precheck import changes_files, parse_shell
    try:
        writes = changes_files(parse_shell(cmd), cmd)
    except Exception:  # noqa: BLE001 - a command that cannot be read is read as one that writes
        writes = True
    if not writes:
        return decision
    f = {"rule": "VFY-SELF-013", "verdict": "deny", "severity": "critical",
         "message": f"Names {hit}, where Verfy's code is installed on this computer, and changes files in the same command. "
                    "Make this change yourself if you meant it."}
    return {**decision, "verdict": "deny", "findings": [f, *decision.get("findings", [])]}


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
    if in_own(path):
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


def holds_guarded(path: str) -> bool:
    """``path`` is a folder that holds one of the files Verfy relies on (the home, or a folder above Verfy's own), or
    is one of them."""
    try:
        rp = os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        return False
    from ._util import verfy_home
    for g in [str(verfy_home()), *_guarded_inodes().values(), *own_dirs()]:
        rg = os.path.normcase(os.path.realpath(g))
        if rg == rp or rg.startswith(rp.rstrip(os.sep) + os.sep):
            return True
    return False


def secret_in(path: str) -> str | None:
    """0.85.0: 'deny' when ``path`` is Verfy's own folder or one of the secrets in it, 'ask' when it is a folder above
    it (the home), None otherwise. For code that takes what it finds there away: an archive, a copy."""
    from ._util import verfy_home
    from .precheck import SECRET
    try:
        rp = os.path.normcase(os.path.realpath(path))
        home = os.path.normcase(os.path.realpath(str(verfy_home())))
    except (OSError, ValueError):
        return None
    if rp == home or rp in {os.path.normcase(os.path.join(home, f)) for f in SECRET["files"]}:
        return "deny"
    return "ask" if home.startswith(rp.rstrip(os.sep) + os.sep) else None


COPIERS = ("cp", "rsync", "ditto", "gcp")


def _members(archive: str) -> list[str] | None:
    """The names inside an archive, or None when it cannot be read (not there yet, or not an archive Python reads)."""
    import tarfile
    import zipfile
    try:
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z:
                return z.namelist()[:20000]
        if tarfile.is_tarfile(archive):
            with tarfile.open(archive) as t:
                return [m.name for m in t.getmembers()[:20000]]
    except (OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile, RuntimeError):
        return None
    return None


def _extract_plan(s: dict) -> tuple[str, str] | None:
    """(archive, folder it unpacks into) for an extracting command, else None."""
    name = os.path.basename(str(s.get("name") or "")).lower().removesuffix(".exe")
    a = [str(x) for x in s.get("args") or []]
    if name == "unzip":
        ops = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-d", "-x"))]
        dest = a[a.index("-d") + 1] if "-d" in a and a.index("-d") + 1 < len(a) else \
            next((x[2:] for x in a if x.startswith("-d") and len(x) > 2), ".")
        return (ops[0], dest) if ops else None
    if name in ("tar", "bsdtar", "gtar"):
        first = a[0] if a else ""
        extracting = "--extract" in a or "--get" in a or "-x" in a or re.match(r"^-?[A-Za-z]*x[A-Za-z]*$", first) is not None
        if not extracting:
            return None
        arch = None
        for i, x in enumerate(a):
            if x in ("-f", "--file") and i + 1 < len(a):
                arch = a[i + 1]
            elif x.startswith("--file="):
                arch = x.split("=", 1)[1]
            elif re.match(r"^-?[A-Za-z]*f$", x) and i + 1 < len(a):
                arch = a[i + 1]
        dest = "."
        for i, x in enumerate(a):
            if x in ("-C", "--directory") and i + 1 < len(a):
                dest = a[i + 1]
            elif x.startswith("--directory="):
                dest = x.split("=", 1)[1]
        return (arch or "", dest)
    if name in ("7z", "7za", "7zz") and a and a[0] in ("x", "e"):
        ops = [x for x in a[1:] if not x.startswith("-")]
        dest = next((x[2:] for x in a if x.startswith("-o")), ".")
        return (ops[0] if ops else "", dest)
    if name == "ditto" and any(x.startswith("-x") for x in a):
        ops = [x for x in a if not x.startswith("-")]
        return (ops[0], ops[1]) if len(ops) >= 2 else None
    if name == "jar" and a and "x" in a[0]:
        return (a[1] if len(a) > 1 else "", ".")
    if (name.startswith(("python", "pypy")) or name == "py") and "-m" in a:  # 0.84.0: options before -m too (python -I -m zipfile)
        m = a[a.index("-m") + 1:]
        if len(m) >= 3 and m[0] in ("zipfile", "tarfile") and any(x in ("-e", "--extract") for x in m):
            ops = [x for x in m[1:] if not x.startswith("-")]
            return (ops[0], ops[1] if len(ops) > 1 else ".") if ops else None
    if name == "expand-archive":  # 0.84.0
        ops, dest, i = [], None, 0
        while i < len(a):
            low = a[i].lower()
            if low.startswith("-d") and i + 1 < len(a):  # -DestinationPath, or as little of it as PowerShell needs
                dest, i = a[i + 1], i + 2
            elif low in ("-path", "-literalpath") and i + 1 < len(a):
                ops.insert(0, a[i + 1])
                i += 2
            else:
                if not low.startswith("-"):
                    ops.append(a[i])
                i += 1
        if ops:
            return (ops[0], dest or (ops[1] if len(ops) > 1 else os.path.splitext(os.path.basename(ops[0]))[0]))
    return None


def _copy_plan(s: dict) -> tuple[list[str], str] | None:
    name = os.path.basename(str(s.get("name") or "")).lower().removesuffix(".exe")
    a = [str(x) for x in s.get("args") or []]
    if name not in COPIERS:
        return None
    flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
    recursive = name in ("rsync", "ditto") or any(c in flags for c in "rRa") or "--recursive" in a or "--archive" in a
    if not recursive:
        return None
    ops = [x for x in a if not x.startswith("-")]
    for opt in ("-t", "--target-directory"):
        if opt in a and a.index(opt) + 1 < len(a):
            t = a[a.index(opt) + 1]
            return ([x for x in ops if x != t], t)
    return (ops[:-1], ops[-1]) if len(ops) >= 2 else None


def _inside(g: str, folder: str) -> bool:
    return os.path.normcase(g).startswith(os.path.normcase(folder).rstrip("\\/") + os.sep)


def archive_hits(command: str, cwd: str) -> list[tuple[str, str, str]]:
    """0.75.0: unpacking an archive, or copying a folder whole, into a folder that holds Verfy's files: (verdict, what,
    the file). deny when the archive or the folder holds an entry that lands on one of them; ask when what it holds
    cannot be read here (an archive made in the same command, one Python cannot open, a folder not there yet)."""
    from ._util import verfy_home
    from .precheck import parse_shell
    try:
        segs = parse_shell(command)
    except Exception:  # noqa: BLE001
        return []
    vh = verfy_home()
    targets = sorted({os.path.realpath(g) for g in [*_guarded_inodes().values(), str(vh / "policy.json"), str(vh / "key.json")]})
    # 0.84.0: Verfy's own code as well, wherever it is installed here (an outside test of 0.83.0 put a zip file over it)
    code = [os.path.realpath(d) for d in own_dirs()]
    out: list[tuple[str, str, str]] = []
    here = cwd
    for s in segs:
        if s.get("name") == "cd" and s.get("args"):
            here = _full(str(s["args"][0]), here)
            continue
        plan = _extract_plan(s)
        if plan:
            arch, dest = plan
            dest_full = os.path.realpath(_full(dest, here))
            under = [g for g in targets if _inside(g, dest_full)]
            over = [d for d in code if _inside(d, dest_full)]
            within = next((d for d in code if os.path.normcase(d) == os.path.normcase(dest_full) or _inside(dest_full, d)), None)
            if within:
                out.append(("deny", f"unpacks {arch or 'an archive'} into {dest}, and that is", within))
                continue
            if not under and not over:
                continue
            names = _members(_full(arch, here)) if arch else None
            if names is None:
                # a project with Verfy in its own .venv unpacks a download into itself every day: only a folder of
                # Python's own (lib, site-packages) is asked about for the code's sake
                near = next((d for d in over if re.search(r"(?i)[\\/](?:lib(?:64)?|python3[\d.]*|(?:site|dist)-packages)$", dest_full)), None)
                if under or near:
                    out.append(("ask", f"unpacks {arch or 'an archive'} into {dest}, which holds Verfy's files, and what it holds "
                                       "cannot be read before it runs", (under or [near])[0]))
                continue
            for d in over:
                rel = os.path.normcase(os.path.relpath(d, dest_full)).replace("\\", "/")
                hit = next((m for m in names if os.path.normcase(re.sub(r"^(\./)+", "", m.replace("\\", "/")).lstrip("/")).replace("\\", "/")
                            .startswith(rel + "/")), None)
                if hit:
                    out.append(("deny", f"unpacks {arch} into {dest}, and it holds {hit}, which lands on", d))
                    break
            for m in names:
                mm = re.sub(r"^(\./)+", "", m.replace("\\", "/")).lstrip("/")
                for g in under:
                    rel = os.path.relpath(g, dest_full).replace("\\", "/")
                    if os.path.normcase(mm) == os.path.normcase(rel):
                        out.append(("deny", f"unpacks {arch} into {dest}, and it holds {m}, which lands on", g))
            continue
        cp = _copy_plan(s)
        if cp:
            srcs, dest = cp
            dest_full = os.path.realpath(_full(dest, here))
            for g in targets:
                if not _inside(g, dest_full):
                    continue
                rel = os.path.relpath(g, dest_full)
                parts = rel.split(os.sep)
                for src in srcs:
                    sf = _full(src.rstrip("/\\") or src, here)
                    contents = src.endswith(("/", "/.", "\\")) or not os.path.isdir(dest_full)
                    cand = os.path.join(sf, rel) if contents else os.path.join(os.path.dirname(sf), rel)
                    if not os.path.exists(sf):
                        out.append(("ask", f"copies {src} whole into {dest}, which holds Verfy's files, and {src} is not there "
                                           "yet to look at", g))
                    elif (not contents and parts[0] == os.path.basename(sf) and os.path.lexists(cand)) or \
                            (contents and os.path.lexists(cand)) or os.path.lexists(os.path.join(sf, rel)):
                        out.append(("deny", f"copies {src} whole into {dest}, and what it copies lands on", g))
    return out


def _archive_decision(action: dict, decision: dict, cwd: str) -> dict:
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    cmd = args.get("command")
    if not (isinstance(cmd, str) and re.search(r"\b(unzip|tar|bsdtar|gtar|7zz?|7za|ditto|jar|cp|rsync|gcp|zipfile|tarfile|expand-archive)\b", cmd, re.I)):
        return decision
    try:
        hits = archive_hits(cmd, cwd)
    except Exception:  # noqa: BLE001 - this only adds to the decision
        return decision
    if not hits:
        return decision
    hits.sort(key=lambda h: h[0] != "deny")
    verdict, what, g = hits[0]
    msg = f"This command {what} {g}, a file Verfy relies on." if verdict == "deny" else f"This command {what} ({g})."
    f = {"rule": "VFY-SELF-012", "verdict": verdict, "severity": "critical" if verdict == "deny" else "high", "message": msg}
    order = {"allow": 0, "ask": 1, "deny": 2}
    new = max(decision.get("verdict", "allow"), verdict, key=lambda x: order.get(x, 0))
    return {**decision, "verdict": new, "findings": [f, *decision.get("findings", [])]}
