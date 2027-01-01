"""The strings a piece of Python builds, worked out before it runs (0.75.0).

A path to Verfy's key or policy can be written whole, which the rules see, or put together while the code runs:
``os.path.join(os.path.expanduser('~'), '.ver' + 'fy', 'key.json')``, ``f"{home}/.{'yfrev'[::-1]}/key.json"``,
``''.join(map(chr, [...]))``, ``base64.b64decode('...').decode()``. This works out every expression in the code that
is made only of constants and of the few calls that join or turn text (no call that reads anything outside the code is
made: it is an interpreter of a small part of Python, on the syntax tree, never ``eval``), with the names the code
assigns from such expressions, and gives the strings that come out. scripts.py checks them against where Verfy's files
are on this computer.

It also says what the code does with folders: walking one (``os.walk``, ``glob``, ``rglob``, ``listdir``...), and
unpacking or copying into one (``extractall``, ``copytree``, ``unpack_archive``, ``move``). 0.85.0: and what it packs or
copies whole (``make_archive``, ``ZipFile.write``, ``TarFile.add``, ``copytree``).

0.76.0 (an outside review of 0.75.0): names the code gives modules and functions (``import os as o``, ``from os import
environ, walk``, ``e = os.environ``) are followed; ``os.environ[...]``, ``dict(os.environ)``, ``os.environ.copy()``,
``os.path.expandvars``, ``HOMEDRIVE`` + ``HOMEPATH``, ``pwd.getpwuid(...).pw_dir``, ``getpass.getuser()`` and ``a or b``
give the home they name; and it says whether the code opens, reads or changes files (``touches``), for a walk over a
folder that holds Verfy's files that then opens what it finds, whatever names it looks for.
"""

from __future__ import annotations

import ast
import base64
import codecs
import fnmatch
import os

MAX_NODES = 20000
MAX_LEN = 4096
_HOME_VARS = ("HOME", "USERPROFILE")
# the modules whose names the code may give another name (import os as o, e = os.environ)
_MODULES = ("os", "posixpath", "ntpath", "pathlib", "glob", "shutil", "base64", "codecs", "pwd", "getpass", "zipfile",
            "tarfile", "io", "subprocess")
# calls that open, read or change a file
_TOUCH = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "copy", "copy2", "copyfile", "replace", "rename",
          "unlink", "remove", "symlink_to", "hardlink_to", "link", "symlink", "chmod", "truncate"}


class _Env:
    """os.environ, as a value: indexing it or .get on it gives the variables the code can be sure of (the home)."""


ENV = _Env()


class _Unknown(Exception):
    pass


class Strings:
    def __init__(self, home: str):
        self.home = home
        self.env: dict[str, object] = {}
        self.found: list[str] = []
        self.walks: list[str] = []      # folders the code walks or lists
        self.unpacks: list[str] = []    # folders it unpacks or copies into
        self.packs: list[str] = []      # 0.85.0: folders or files it puts in an archive or copies whole
        self.archives = False           # 0.85.0: it uses zipfile or tarfile
        self.packing = False            # 0.85.0: it writes files into an archive
        self.chdirs: list[str] = []     # folders it moves to
        self.commands: list[str] = []   # 0.78.0: commands it hands to the shell, worked out
        self.literals: set[str] = set()
        self.alias: dict[str, str] = {}  # a name the code gave a module or one of its parts -> the dotted name
        self.touches = False             # the code opens, reads or changes files

    def dotted(self, n: ast.AST) -> str:
        d = _dotted(n)
        if d:
            head, dot, rest = d.partition(".")
            if head in self.alias:
                return self.alias[head] + dot + rest
        return d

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
            if self.alias.get(n.id) == "os.environ":
                return ENV
            raise _Unknown
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            for e in n.values:  # the first that is worked out and not empty: `os.getenv("USERPROFILE") or os.getenv("HOME")`
                try:
                    v = self.val(e, d)
                except _Unknown:
                    continue
                if v:
                    return v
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
            if base is ENV:
                return self._env_var(self.val(n.slice, d))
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
            raise _Unknown
        if isinstance(n, ast.Attribute):
            dn = self.dotted(n)
            if dn in ("os.sep", "os.path.sep"):
                return "/"
            if dn == "os.environ":
                return ENV
            if n.attr == "pw_dir" and isinstance(n.value, ast.Call) and self.dotted(n.value.func) in ("pwd.getpwuid", "pwd.getpwnam"):
                return self.home
            raise _Unknown
        if isinstance(n, ast.Call):
            return self._call(n, d)
        raise _Unknown

    def _env_var(self, name: object) -> str:
        if name in _HOME_VARS:
            return self.home
        if name in ("HOMEDRIVE", "HOMEPATH"):
            drive, rest = os.path.splitdrive(self.home)
            return drive if name == "HOMEDRIVE" else rest
        if name == "VERFY_HOME":
            from ._util import verfy_home
            return str(verfy_home())
        raise _Unknown

    def _expandvars(self, s: str) -> str:
        import re

        def one(m):
            name = m.group(1) or m.group(2) or m.group(3)
            try:
                return self._env_var(name)
            except _Unknown:
                return m.group(0)
        return re.sub(r"\$\{(\w+)\}|\$(\w+)|%(\w+)%", one, s)

    def _call(self, n: ast.Call, d: int) -> object:
        f = self.dotted(n.func)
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
        if f in ("os.getenv", "os.environ.get") or (name == "get" and isinstance(n.func, ast.Attribute)
                                                     and _quiet(self.val, n.func.value, d) is ENV):
            try:
                return self._env_var(a(0))
            except _Unknown:
                if len(args) > 1:
                    return a(1)
                raise
        if (f in ("dict",) and len(args) == 1 and _quiet(self.val, args[0], d) is ENV) or (
                name == "copy" and not args and isinstance(n.func, ast.Attribute) and _quiet(self.val, n.func.value, d) is ENV):
            return ENV
        if f in ("os.path.expandvars", "posixpath.expandvars", "ntpath.expandvars"):
            v = a(0)
            if isinstance(v, str):
                return self._expandvars(v)
        if f in ("pwd.getpwuid", "pwd.getpwnam"):
            return ["", "", 0, 0, "", self.home, ""]
        if f in ("getpass.getuser", "os.getlogin"):
            return os.path.basename(self.home.rstrip("/\\"))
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
        self.archives = "zipfile" in text or "tarfile" in text or "py7zr" in text
        nodes = list(ast.walk(tree))[:MAX_NODES]
        # the names the code gives modules and their parts
        for n in nodes:
            if isinstance(n, ast.Import):
                for al in n.names:
                    if al.asname and al.name.split(".")[0] in _MODULES:
                        self.alias[al.asname] = al.name
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level and n.module.split(".")[0] in _MODULES:
                for al in n.names:
                    if al.name != "*":
                        self.alias[al.asname or al.name] = f"{n.module}.{al.name}"
        for _ in range(2):
            for n in nodes:
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                        and isinstance(n.value, (ast.Attribute, ast.Name)):
                    dn = self.dotted(n.value)
                    if dn and dn.split(".")[0] in _MODULES and dn != n.targets[0].id:
                        self.alias[n.targets[0].id] = dn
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
        f = self.dotted(n.func)
        name = n.func.attr if isinstance(n.func, ast.Attribute) else (f.rsplit(".", 1)[-1] if f else "")
        if name in _TOUCH or f in ("io.open", "os.open"):
            self.touches = True

        def first(default="."):
            if not n.args:
                return default
            try:
                return str(self.val(n.args[0]))
            except Exception:  # noqa: BLE001
                return None

        if f in SHELL_RUNS or (name in ("system", "popen") and f.startswith("os")) or name in ("getoutput", "getstatusoutput"):
            # 0.78.0: the command, as worked out (os.system(base64.b64decode('...').decode()) is `rm -rf ~`)
            if n.args:
                try:
                    v = self.val(n.args[0])
                    if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
                        v = " ".join(v)
                    if isinstance(v, str) and v.strip() and len(self.commands) < 50:
                        self.commands.append(v)
                except Exception:  # noqa: BLE001 - not worked out
                    pass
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
        elif name == "glob" and isinstance(n.func, ast.Attribute) and n.args:  # Path(x).glob('**/*'): a pathlib `*` matches .verfy too
            where, pat = _quiet(self.val, n.func.value), _quiet(self.val, n.args[0])
            if where is not None and isinstance(pat, str) and ("**" in pat or fnmatch.fnmatchcase(".verfy", pat.split("/")[0].lower())):
                self.walks.append(str(where))
        self._packs(n, name, f)
        if name == "chdir" and n.args:  # 0.84.0: what a relative folder is measured from after it
            where = first(None)
            if where:
                self.chdirs.append(where)
        if f in ("zipfile.main", "tarfile.main") and n.args:
            v = _quiet(self.val, n.args[0])
            if isinstance(v, (list, tuple)) and any(x in ("-e", "--extract") for x in v):
                ops = [str(x) for x in v if not str(x).startswith("-")]
                self.unpacks.append(ops[1] if len(ops) > 1 else ".")
        if name in ("extractall", "extract", "unpack_archive", "copytree", "move", "copy_tree"):
            target = None
            for kw in n.keywords:
                if kw.arg in ("path", "dst", "extract_dir", "dest"):
                    try:
                        target = str(self.val(kw.value))
                    except Exception:  # noqa: BLE001
                        target = None
            if target is None:
                pos = {"extractall": 0, "extract": 1, "unpack_archive": 1, "copytree": 1, "move": 1, "copy_tree": 1}[name]
                if len(n.args) > pos:
                    try:
                        target = str(self.val(n.args[pos]))
                    except Exception:  # noqa: BLE001
                        target = None
                elif name in ("extractall", "unpack_archive") or (name == "extract" and self.chdirs):
                    target = "."
            if target is not None:
                self.unpacks.append(target)


    def _packs(self, n: ast.Call, name: str, f: str) -> None:
        """0.85.0 (an outside test of 0.84.1 packed the home folder, Verfy's secrets in it, with zipfile): what an
        archive is made of, and what a folder copy takes."""
        def arg(pos: int, *names: str) -> str | None:
            for kw in n.keywords:
                if kw.arg in names:
                    v = _quiet(self.val, kw.value)
                    return None if v is None else str(v)
            v = _quiet(self.val, n.args[pos]) if len(n.args) > pos else None
            return None if v is None else str(v)
        if name == "make_archive":
            root, base = arg(2, "root_dir"), arg(3, "base_dir")
            self.packs.append(os.path.join(root or ".", base) if base else root or ".")
        elif name in ("copytree", "copy_tree", "move"):
            self.packs.append(arg(0, "src") or "")
        elif f in ("zipfile.main", "tarfile.main") and n.args:
            v = _quiet(self.val, n.args[0])
            if isinstance(v, (list, tuple)) and any(x in ("-c", "--create") for x in v):
                self.packs += [str(x) for x in v if not str(x).startswith("-")][1:]
        elif self.archives and name in ("add", "write", "writeall", "gettarinfo"):
            self.packing = True
            self.packs.append(arg(0, "name", "filename") or "")


SHELL_RUNS = ("os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
              "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput", "os.execl", "os.execlp", "os.execv", "os.execvp",
              "os.spawnl", "os.spawnlp", "pty.spawn")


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


def _quiet(fn, *args):
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001 - not worked out
        return None


def strings(text: str, home: str) -> Strings:
    return Strings(home).run(text)
