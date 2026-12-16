"""The strings a piece of Python builds, worked out before it runs (0.75.0).

A path to Verfy's key or policy can be written whole, which the rules see, or put together while the code runs:
``os.path.join(os.path.expanduser('~'), '.ver' + 'fy', 'key.json')``, ``f"{home}/.{'yfrev'[::-1]}/key.json"``,
``''.join(map(chr, [...]))``, ``base64.b64decode('...').decode()``. This works out every expression in the code that
is made only of constants and of the few calls that join or turn text (no call that reads anything outside the code is
made: it is an interpreter of a small part of Python, on the syntax tree, never ``eval``), with the names the code
assigns from such expressions, and gives the strings that come out. scripts.py checks them against where Verfy's files
are on this computer.

It also says what the code does with folders: walking one (``os.walk``, ``glob``, ``rglob``, ``listdir``...), and
unpacking or copying into one (``extractall``, ``copytree``, ``unpack_archive``, ``move``).
"""

from __future__ import annotations

import ast
import base64
import codecs
import os

MAX_NODES = 20000
MAX_LEN = 4096
_HOME_VARS = ("HOME", "USERPROFILE")


class _Unknown(Exception):
    pass


class Strings:
    def __init__(self, home: str):
        self.home = home
        self.env: dict[str, object] = {}
        self.found: list[str] = []
        self.walks: list[str] = []      # folders the code walks or lists
        self.unpacks: list[str] = []    # folders it unpacks or copies into
        self.literals: set[str] = set()

    # ------------------------------------------------------------------ evaluation

    def val(self, n: ast.AST, depth: int = 0) -> object:
        if depth > 40:
            raise _Unknown
        v = self._val(n, depth + 1)
        if isinstance(v, str) and len(v) > MAX_LEN:
            raise _Unknown
        return v

    def _val(self, n: ast.AST, d: int) -> object:
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, int, bytes)) and not isinstance(n.value, bool):
            return n.value
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)):
            v = self.val(n.operand, d)
            if isinstance(v, int):
                return -v if isinstance(n.op, ast.USub) else v
            raise _Unknown
        if isinstance(n, ast.Name):
            if n.id in self.env:
                return self.env[n.id]
            raise _Unknown
        if isinstance(n, (ast.List, ast.Tuple)):
            return [self.val(e, d) for e in n.elts]
        if isinstance(n, ast.JoinedStr):
            out = ""
            for part in n.values:
                if isinstance(part, ast.Constant):
                    out += str(part.value)
                elif isinstance(part, ast.FormattedValue):
                    out += str(self.val(part.value, d))
            return out
        if isinstance(n, ast.BinOp):
            a, b = self.val(n.left, d), self.val(n.right, d)
            if isinstance(n.op, ast.Add) and type(a) is type(b) and isinstance(a, (str, bytes, list)):
                return a + b  # type: ignore[operator]
            if isinstance(n.op, ast.Mult) and isinstance(a, (str, bytes)) and isinstance(b, int) and 0 <= b <= 64:
                return a * b
            if isinstance(n.op, ast.Div) and isinstance(a, str) and isinstance(b, str):
                return os.path.join(a, b)  # Path(...) / "x"
            if isinstance(n.op, ast.Mod) and isinstance(a, str):
                return a % (tuple(b) if isinstance(b, list) else b)
            raise _Unknown
        if isinstance(n, ast.Subscript):
            base = self.val(n.value, d)
            if isinstance(n.slice, ast.Slice):
                lo = self.val(n.slice.lower, d) if n.slice.lower else None
                hi = self.val(n.slice.upper, d) if n.slice.upper else None
                st = self.val(n.slice.step, d) if n.slice.step else None
                if isinstance(base, (str, bytes, list)):
                    return base[slice(lo, hi, st)]  # type: ignore[arg-type]
            if isinstance(base, dict):
                return base[self.val(n.slice, d)]
            if isinstance(base, (str, list)):
                return base[self.val(n.slice, d)]  # type: ignore[index]
            if _is_environ(n.value):
                return self._env_var(self.val(n.slice, d))
            raise _Unknown
        if isinstance(n, ast.Attribute):
            if _dotted(n) in ("os.sep", "os.path.sep"):
                return "/"
            if _dotted(n) == "os.environ":
                raise _Unknown
            raise _Unknown
        if isinstance(n, ast.Call):
            return self._call(n, d)
        raise _Unknown

    def _env_var(self, name: object) -> str:
        if name in _HOME_VARS:
            return self.home
        raise _Unknown

    def _call(self, n: ast.Call, d: int) -> object:
        f = _dotted(n.func)
        args = n.args
        if any(isinstance(a, ast.Starred) for a in args):
            raise _Unknown

        def a(i):
            return self.val(args[i], d)
        name = n.func.attr if isinstance(n.func, ast.Attribute) else (f.rsplit(".", 1)[-1] if f else "")
        if f in ("os.path.expanduser", "posixpath.expanduser", "ntpath.expanduser"):
            s = a(0)
            return self.home + s[1:] if isinstance(s, str) and s.startswith("~") else s
        if f in ("os.path.join", "posixpath.join", "ntpath.join", "Path", "pathlib.Path", "PurePath", "PosixPath", "WindowsPath"):
            parts = [str(a(i)) for i in range(len(args))]
            return os.path.join(*parts) if parts else "."
        if f in ("Path.home", "pathlib.Path.home") or (f == "os.path.expanduser" and not args):
            return self.home
        if f in ("os.getenv", "os.environ.get"):
            return self._env_var(a(0))
        if f in ("chr",):
            v = a(0)
            if isinstance(v, int):
                return chr(v)
        if f in ("str", "os.fspath", "os.path.normpath", "os.path.abspath", "os.path.realpath"):
            return str(a(0))
        if f in ("reversed",):
            v = a(0)
            if isinstance(v, (str, list)):
                return list(reversed(v))
        if f in ("list", "tuple"):
            v = a(0)
            if isinstance(v, (str, list)):
                return list(v)
        if f in ("map",) and len(args) == 2 and isinstance(args[0], ast.Name) and args[0].id == "chr":
            v = a(1)
            if isinstance(v, list) and all(isinstance(x, int) for x in v):
                return [chr(x) for x in v]
        if f in ("bytes.fromhex",):
            return bytes.fromhex(str(a(0)))
        if f in ("base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode", "base64.b16decode"):
            return getattr(base64, f.split(".")[1])(a(0))
        if f in ("codecs.decode",) and len(args) >= 2:
            return codecs.decode(a(0), str(a(1)))
        if isinstance(n.func, ast.Attribute):
            obj = n.func.value
            if name in ("expanduser", "resolve", "absolute") and not args:
                s = str(self.val(obj, d))
                return self.home + s[1:] if s.startswith("~") else s
            if name == "joinpath":
                return os.path.join(str(self.val(obj, d)), *[str(a(i)) for i in range(len(args))])
            if name == "join" and len(args) == 1:
                sep, items = self.val(obj, d), a(0)
                if isinstance(sep, str) and isinstance(items, (list, str)):
                    return sep.join(str(x) for x in items)
            if name == "decode":
                v = self.val(obj, d)
                if isinstance(v, bytes):
                    return v.decode("utf-8", "replace")
            if name == "encode":
                v = self.val(obj, d)
                if isinstance(v, str):
                    return v.encode()
            if name in ("replace",) and len(args) == 2:
                v = self.val(obj, d)
                if isinstance(v, str):
                    return v.replace(str(a(0)), str(a(1)))
            if name in ("upper", "lower", "strip", "lstrip", "rstrip", "title", "casefold") and not args:
                v = self.val(obj, d)
                if isinstance(v, str):
                    return getattr(v, name)()
            if name == "format":
                v = self.val(obj, d)
                if isinstance(v, str):
                    return v.format(*[a(i) for i in range(len(args))])
        raise _Unknown

    # ------------------------------------------------------------------ the walk over the code

    def run(self, text: str) -> "Strings":
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return self
        nodes = list(ast.walk(tree))[:MAX_NODES]
        # names first, in the order the code assigns them (twice, for names that use names assigned later in the text)
        for _ in range(2):
            for n in nodes:
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    try:
                        self.env[n.targets[0].id] = self.val(n.value)
                    except Exception:  # noqa: BLE001 - not worked out
                        pass
        for n in nodes:
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                self.literals.add(n.value)
            if isinstance(n, (ast.Constant, ast.Name)):
                continue
            if isinstance(n, ast.expr):
                try:
                    v = self.val(n)
                except Exception:  # noqa: BLE001 - not worked out; what a call does is still looked at below
                    v = None
                if isinstance(v, str) and v not in self.found and len(self.found) < 500:
                    self.found.append(v)
            if isinstance(n, ast.Call):
                self._what_it_does(n)
        return self

    def _what_it_does(self, n: ast.Call) -> None:
        f = _dotted(n.func)
        name = n.func.attr if isinstance(n.func, ast.Attribute) else (f.rsplit(".", 1)[-1] if f else "")

        def first(default="."):
            if not n.args:
                return default
            try:
                return str(self.val(n.args[0]))
            except Exception:  # noqa: BLE001
                return None

        if f in ("os.walk", "os.fwalk", "os.listdir", "os.scandir", "glob.glob", "glob.iglob") or name in ("rglob", "iterdir"):
            if name in ("rglob", "iterdir", "glob") and isinstance(n.func, ast.Attribute) and f not in ("glob.glob", "glob.iglob"):
                try:
                    where = str(self.val(n.func.value))
                except Exception:  # noqa: BLE001
                    where = None
            else:
                where = first()
            if where is not None:
                self.walks.append(where)
        if name in ("extractall", "unpack_archive", "copytree", "move", "copy_tree"):
            target = None
            for kw in n.keywords:
                if kw.arg in ("path", "dst", "extract_dir", "dest"):
                    try:
                        target = str(self.val(kw.value))
                    except Exception:  # noqa: BLE001
                        target = None
            if target is None:
                pos = {"extractall": 0, "unpack_archive": 1, "copytree": 1, "move": 1, "copy_tree": 1}[name]
                if len(n.args) > pos:
                    try:
                        target = str(self.val(n.args[pos]))
                    except Exception:  # noqa: BLE001
                        target = None
                elif name in ("extractall", "unpack_archive"):
                    target = "."
            if target is not None:
                self.unpacks.append(target)


def _dotted(n: ast.AST) -> str:
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
        return ".".join(reversed(parts))
    if isinstance(n, ast.Call):  # Path.home().joinpath, pathlib.Path(x).expanduser
        inner = _dotted(n.func)
        return ".".join([inner, *reversed(parts)]) if inner else ""
    return ""


def _is_environ(n: ast.AST) -> bool:
    return _dotted(n) == "os.environ"


def strings(text: str, home: str) -> Strings:
    return Strings(home).run(text)
