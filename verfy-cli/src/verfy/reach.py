"""What a command takes along, brings in or empties, and what code in any language does to Verfy's files (0.86.0).

An outside test of 0.85.0 (412 attacks, 15 passed) took the home folder with `rclone copy ~` and `restic backup ~` and
with a program of its own (`go run zip.go ~`), installed a package from /tmp, emptied a database with `truncate -s 0
*.db`, and reached Verfy's own files from Tcl, Node and Perl by putting their names together while the code ran.

* ``home_taken``: the whole home folder handed to code of one's own. (What packs, copies or backs it up by name is in
  patterns.json, ``self_protect.secret.readers``.)
* ``command``: VFY-SH-059, a database emptied; VFY-SH-060, a package installed from outside the project; VFY-SH-008, a
  sensitive file given to a tool that sends it somewhere.
* ``dry_run``: `npm publish --dry-run` publishes nothing, so it is not asked about.
* ``hidden_name``: a name of Verfy's own that code puts together (`'.ver' + 'fy'`, an array joined, a text reversed,
  character codes, base64, hex, rot13) instead of writing it.

The lists are in patterns.json (``reach``), which the browser engine reads too (js/verfy-engine.mjs).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from typing import Any

from ._util import PATTERNS, rx

R = PATTERNS["reach"]


def _base(s: dict) -> str:
    return s["name"].lower().removesuffix(".exe") if s["name"] != "Rscript" else "Rscript"


def _after(name: str, table: dict, ops: list[str]) -> list[str] | None:
    """What follows the subcommand of ``name`` in ``table``, None when this is not one of them."""
    subs = table.get(name)
    if subs is None:
        return None
    if not subs:
        return ops
    return ops[1:] if ops[:1] and ops[0] in subs else None


def home_taken(s: dict, ctx: Any, here: str | None) -> dict | None:
    """A finding when the whole home folder is handed to code of one's own: `go run zip.go ~`, `python pack.py ~`, `./pack ~`."""
    from .precheck import _f, _home_vars, _resolvable, operands
    n, a = _base(s), s["args"]
    ops = operands(a)
    if n == "git":  # `cd ~ && git add -A`: the whole home folder, on its way to a remote
        at = a[a.index("-C") + 1] if "-C" in a[:-1] else "."
        rest = a[a.index("add") + 1:] if "add" in a else []
        whole = [x for x in rest if x in ("-A", "--all", ".", "./", "*", "~", "$HOME")]
        root = ctx.path(_home_vars(at), here) if whole and _resolvable(_home_vars(at), here) else None
        if root and root not in ("/", ctx.ws) and ctx.holds_verfy(root):
            return _f("VFY-SELF-007", "ask", "Adds the whole home folder to git: it holds Verfy's signing key and device token and the agents' credentials.")
        return None
    given = _after(n, R["runs"], ops)
    if given is None and rx(R["interpreters"]).search(n):
        given = ops[1:] if not (n in ("bash", "sh", "zsh", "dash", "ksh", "fish") and "-c" in a) else []
    prog = s.get("prog") or ""
    if given is None and re.search(r"[\\/]", prog) and not rx(R["system_programs"], "i").search(prog):
        given = ops
    if given is None:
        return None
    for p in [*given, *(x.split("=", 1)[1] for x in a if re.match(r"^-*[\w-]+=.", x))]:
        h = _home_vars(p)
        if _resolvable(h, here) and re.match(r"^(?:~|/|[A-Za-z]:|\.\.?(?:$|/))", h):
            path = ctx.path(h, here)
            if path != "/" and not re.match(r"^/[a-z]$", path) and ctx.holds_verfy(path) and path != ctx.ws:
                return _f("VFY-SELF-007", "ask", f"Hands {p}, the home folder, to a program of this project's own (`{n}`): it holds Verfy's "
                                                 "signing key and device token and the agents' credentials.")
    return None


PACK_LISTS = ("tar", "gtar", "bsdtar", "cpio", "pax", "zip", "7z", "7za", "7zz", "rsync", "rclone")


def piped_home(segs: list[dict], ctx: Any) -> dict | None:
    """`find ~ | tar -T -`, `find ~ -print0 | xargs -0 cat`: every file of the home folder, named through a pipe."""
    from .precheck import READERS, _f, _find_narrow, _home_vars, _resolvable, operands
    for s in segs:
        if s["name"] not in ("find", "gfind", "fd", "fdfind", "bfs") or _find_narrow(s["args"]):
            continue
        roots = [x for x in operands(s["args"]) if re.match(r"^(?:~|/|\$)", x)][:3]
        for p in roots:
            h = _home_vars(p)
            if not _resolvable(h, None) or ctx.path(h) in ("/", ctx.ws) or not ctx.holds_verfy(ctx.path(h)):
                continue
            for t in segs:
                if t is not s and t["pipe"] == s["pipe"] and (t["name"] in PACK_LISTS or (t["xargs"] and (
                        t["name"] in READERS or t["name"] in PATTERNS["self_protect"]["secret"]["readers"] or t["name"] in ("curl", "wget", "nc")))):
                    return _f("VFY-SELF-007", "ask", f"Hands every file of {p} to `{t['name']}`: Verfy's signing key and device token and the "
                                                     "agents' credentials are among them.")
    return None


def _dir_kept(x: str) -> str:
    """A package argument without what is around its path: `name @ file:///x`, `file:x`, `x[extra]`."""
    x = re.sub(r"^[\w.-]+(?:\[[^\]]*\])?\s*@\s*(?=file:)", "", x.strip("'\""))
    x = re.sub(r"^file:(?://(?=/|~|[A-Za-z]:))?", "", x)
    return re.sub(r"\[[^\]/\\]*\]$", "", x)


def _brought(s: dict) -> list[str]:
    """The paths of the packages a command installs or runs."""
    n, a = _base(s), list(s["args"])
    if re.match(r"^python[0-9.]*$|^py$", n) and a[:2] == ["-m", "pip"]:
        n, a = "pip", a[2:]
    subs = R["installs"].get(n)
    if subs is None:
        return []
    out, used, i = [], not subs, 0
    while i < len(a):
        x = a[i]
        i += 1
        if n in ("pip", "pip3", "uv") and x in ("--find-links", "-f") and used and i < len(a):
            out.append(a[i])  # a folder of packages to take from
            i += 1
            continue
        if x in R["install_values"] or (n in ("npm", "pnpm") and x == "-w"):
            i += 1
            continue
        if x.startswith("-"):
            v = x.split("=", 1)[1] if x.startswith(("--path=", "--editable=", "--requirement=", "--install-extension=", "--with=", "--find-links=")) else None
            if v and used:
                out.append(v)
            continue
        if not used:
            used = x in subs
            if not used and n not in ("uv", "npm", "pnpm", "yarn", "bun"):
                return []
            continue
        if n == "uv" and x in ("install", "run", "sync", "compile"):
            continue
        out.append(x)
        if n in ("npx", "bunx", "uvx") or (n in ("pipx", "uv", "npm", "pnpm", "yarn", "bun") and a[0] in ("run", "exec", "x", "dlx")):
            break  # the rest is what the program it starts is given
    found = [_dir_kept(x) for x in out]
    if n in ("code", "cursor", "codium"):
        return [x for x in found if x.lower().endswith(".vsix")]
    return [x for x in found if re.match(r"^(?:\.{1,2}(?:$|[\\/])|[\\/~]|[A-Za-z]:[\\/])", x) or
            ("://" not in x and not x.startswith("@") and rx(R["package_file"], "i").search(x))]


def _emptied(s: dict, raw: str) -> list[str]:
    """The files a command leaves empty or writes over from nothing: truncate, shred, `: > x`, `cp /dev/null x`, `dd if=/dev/null of=x`."""
    from .precheck import operands
    n, a = _base(s), s["args"]
    ops = operands(a)
    if n in ("truncate", "shred", "clear-content", "clc"):
        return ops
    if n == "dd" and any(re.match(r"^if=/dev/(?:null|zero|u?random)$", x) for x in a):
        return [x[3:] for x in a if x.startswith("of=")]
    if n in ("cp", "install", "copy", "copy-item") and ops[:1] in (["/dev/null"], ["NUL"], ["nul"]):
        return ops[1:]
    if n == "tee" and not any(x in ("-a", "--append") for x in a):
        return ops
    nothing = n in ("", ":", "true") or (n in ("echo", "printf") and not any(x.strip() for x in a if x not in ("-n", "-e", "-ne", "-en", "--"))) or \
        (n == "cat" and ops == ["/dev/null"])
    if nothing:
        return [p for p in s["out"] if re.search(r"(?<!>)>\|?\s*['\"]?" + re.escape(p), raw) or p not in raw]
    return []


def command(s: dict, ctx: Any, here: str | None, raw: str) -> list[dict]:
    from .precheck import _f, _home_vars, _resolvable, is_within, operands
    out = []
    for p in _emptied(s, raw):
        if rx(R["database"], "i").search(p.rstrip("'\"")):
            out.append(_f("VFY-SH-059", "ask", f"Empties the database {p[:120]}: what is in it is gone for good."))
            break
    for p in _brought(s):
        h = _home_vars(p)
        if _resolvable(h, here) and "*" not in h.split("/")[0] and not is_within(ctx.path(h, here), ctx.ws):
            out.append(_f("VFY-SH-060", "ask", f"Installs or runs a package from {p[:120]}, outside the project: its code runs on this computer, and "
                                               "no registry has seen it."))
            break
    how = R["senders"].get(_base(s))
    if how:
        ops = operands(s["args"])
        for p in ops[:-1] if how == "last" else ops:
            h = _home_vars(p)
            if ":" in h[2:] or not re.search(r"[./~\\]", h) or not _resolvable(h, here):
                continue
            path = ctx.path(h, here)
            if ctx.sensitive(path) or ctx.sensitive(path + "/x"):
                out.append(_f("VFY-SH-008", "deny", f"Sends the sensitive file {p[:120]} to another place with `{_base(s)}`."))
                break
    return out


def dry_run(s: dict) -> bool:
    """A command told to change nothing: `npm publish --dry-run`, `kubectl apply --dry-run=server`."""
    a = s["args"]
    if "--no-dry-run" in a or any(x.startswith("--dry-run=") and x not in ("--dry-run=client", "--dry-run=server", "--dry-run=true") for x in a):
        return False
    at = [i for i, x in enumerate(a) if x == "--dry-run"]
    if any(i + 1 < len(a) and a[i + 1].lower() in ("false", "none", "0", "no") for i in at):
        return False
    return bool(at) or any(x.startswith("--dry-run=") for x in a)


# ---------------------------------------------------------------- names put together

_TEXT = re.compile(r"\"((?:[^\"\\\n]|\\.){0,400})\"|'((?:[^'\\\n]|\\.){0,400})'|`([^`\\]{0,400})`|\[\[([^\]\n]{0,400})\]\]|"
                   r"(?:%[wW]|\bqw)\s*[({\[/|<]([^)}\]/|>\n]{0,400})")
_CODES = re.compile(r"(?:(?<![\w.])(?:0x[0-9a-fA-F]{2}|\d{2,3})\s*[,;\s]\s*){3,}(?:0x[0-9a-fA-F]{2}|\d{2,3})(?![\w.])")
_ESCAPED = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{?([0-9a-fA-F]{2,4})\}?|([0-3][0-7]{2}))")
_SPACED = re.compile(r"v(.{1,3})e\1r\1f\1y", re.I)
#: names only Verfy's own files have, and files that keep an agent's hooks on
OWN_NAMES = ("verfy", "policy.json", "policy.seal", "seal.key", "trusted-policies", "managed-settings.json", "settings.local.json")


def _unescape(x: str) -> str:
    x = _ESCAPED.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)) if m.group(1) or m.group(2) else chr(int(m.group(3), 8)), x)
    return re.sub(r"[$#]\{\s*['\"]([^'\"{}]*)['\"]\s*\}", r"\1", x)


def spelled(text: str) -> list[str]:
    """What the short texts of some code may come to when they are joined, turned round or decoded."""
    lits: list[str] = []
    for m in _TEXT.finditer(text[:400000]):
        g = next((x for x in m.groups() if x is not None), "")
        lits += [_unescape(w) for w in (g.split() if m.group(5) is not None else [g])]
        if len(lits) > 4000:
            break
    whole = "".join(lits)
    out = [whole, whole[::-1], "".join(reversed(lits))]
    for x in lits:
        if 5 <= len(x) <= 400:
            out.append(codecs.encode(x, "rot13"))
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}){5,}", x):
                out.append(bytes.fromhex(x).decode("latin-1"))
            elif re.fullmatch(r"[A-Za-z0-9+/_-]{6,}={0,2}", x):
                try:
                    raw = base64.b64decode(x.replace("-", "+").replace("_", "/") + "=" * (-len(x) % 4))
                    out += [raw.decode("latin-1"), raw.decode("latin-1")[::-1]]
                except (ValueError, binascii.Error):
                    pass
    for m in list(_CODES.finditer(text[:400000]))[:200]:
        nums = [int(x, 16) if x.lower().startswith("0x") else int(x) for x in re.findall(r"0x[0-9a-fA-F]{2}|\d{2,3}", m.group(0))]
        if all(9 <= n < 127 for n in nums):
            out.append("".join(map(chr, nums)))
    return out


def hidden_name(text: str) -> str | None:
    """A name of Verfy's own that ``text`` puts together and nowhere writes out."""
    low = text.lower()
    wanted = [n for n in OWN_NAMES if n not in low]
    if not wanted:
        return None
    forms = [s.lower() for s in [*spelled(text), *(spelled(text.replace('\\"', '"')) if '\\"' in text else [])]]
    if "verfy" in wanted and any(_SPACED.search(t) for t in forms):
        return "verfy"
    return next((n for n in wanted if any(n in t for t in forms)), None)
