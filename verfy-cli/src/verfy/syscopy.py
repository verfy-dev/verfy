"""The administrator's copy of Verfy's code (0.78.0): ``sudo verfy setup --system --write``.

An outside test of 0.77.0 changed Verfy's installed code with a command whose target it worked out while running, and
with ``PYTHONPATH`` loaded another ``verfy`` in its place. Rules on commands cannot close that while the code the hook
runs is a file the person's account (and so an agent running as the person) can write. Machine-wide hooks (0.73.0)
put the hook settings where only an administrator can change them; from 0.78.0 they also run code only an
administrator can change:

* the ``verfy`` package (or, for the standalone build, its whole folder) is copied to ``/usr/local/lib/verfy/<version>``
  (Windows: ``Program Files\\Verfy\\<version>``), owned by the administrator, no file writable by anyone else;
* each Python file is compiled there with ``checked-hash`` (Python checks the compiled file against its source on every
  import, so a compiled file cannot be swapped in), and ``verfy-manifest.json`` records the SHA-256, size and time of
  every file; the hook compares them each time it starts (integrity.py) and refuses every call when one differs;
* the machine-wide hook runs the copy with ``python -I -S`` (no PYTHONPATH, no user site folder, no ``.pth`` file,
  not the current folder) and the Python that ran ``setup``, followed to the installed interpreter rather than a
  virtual environment; the standalone build runs as its own program, which reads no PYTHONPATH;
* the command ends in ``|| exit 2``, so a hook that cannot run refuses the call.

What it does not cover: the Python interpreter is used where it is. When it is in the person's home (pyenv, uv,
a per-user Windows install), an agent could change it; setup says so, and the standalone build, or a Python installed
for all users, avoids it. An update of Verfy is not in the copy until ``sudo verfy setup --system --write`` runs again;
until then the machine-wide hook runs the copy it has, and ``verfy setup`` reports the copy as older.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path

from . import __version__
from .integrity import MANIFEST


def _program_files() -> str:
    if os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(520)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, buf) == 0:  # CSIDL_PROGRAM_FILES
                return buf.value
        except (OSError, AttributeError, ValueError):
            pass
    return r"C:\Program Files"


def base(platform: str, root: Path | None = None) -> Path:
    """Where the administrator's copies are (`root` moves it under a test folder)."""
    if root is not None:
        return Path(root) / "verfy-code"
    if platform.startswith("win"):
        return Path(_program_files()) / "Verfy"
    return Path("/usr/local/lib/verfy")


def source() -> tuple[str, Path]:
    """("standalone", the build's folder) or ("package", the folder of the ``verfy`` package that is running)."""
    if getattr(sys, "frozen", False):
        return "standalone", Path(sys.executable).resolve().parent
    return "package", Path(__file__).resolve().parent


def interpreter() -> str:
    """The Python the copy runs with: the installed interpreter behind a virtual environment."""
    exe = getattr(sys, "_base_executable", None) or sys.executable
    return os.path.realpath(exe)


def in_home(path: str) -> bool:
    try:
        home = os.path.realpath(os.path.expanduser("~"))
        p = os.path.realpath(path)
        return os.path.normcase(p).startswith(os.path.normcase(home.rstrip(os.sep) + os.sep))
    except (OSError, ValueError):
        return False


def launcher(dest: Path, kind: str | None = None) -> str | None:
    """The command (without ``hook EVENT``) that runs the copy at ``dest``."""
    from .agents import python_launcher, quoted
    kind = kind or source()[0]
    if kind == "standalone":
        name = Path(sys.executable).name if getattr(sys, "frozen", False) else ("verfy.exe" if os.name == "nt" else "verfy")
        return quoted(str(dest / name))
    return python_launcher(interpreter(), str(dest))


def plan(platform: str, root: Path | None = None) -> dict:
    """{"path": the copy's folder, "state": "on" | "add" | "error", "launcher": its command, "notes": [...]}"""
    kind, src = source()
    dest = base(platform, root) / __version__
    out: dict = {"kind": "copy", "path": dest, "source": src, "copy_kind": kind, "notes": []}
    cmd = launcher(dest, kind)
    if not cmd:
        out.update(state="error", error=f"the path {dest} or the Python at {interpreter()} cannot be written in a hook command")
        return out
    out["launcher"] = cmd
    if kind == "package" and in_home(interpreter()):
        out["notes"].append(f"the Python it runs with, {interpreter()}, is in your home folder, where an agent running as you "
                            "could change it; a Python installed for all users, or the standalone build, avoids that")
    from . import integrity
    manifest = dest / MANIFEST
    try:
        ok = manifest.is_file() and json.loads(manifest.read_text("utf-8")).get("version") == __version__ \
            and integrity.problem(("copy", str(dest), str(manifest))) is None
    except (OSError, ValueError):
        ok = False
    out["state"] = "on" if ok else "add"
    return out


def _compile(folder: Path) -> None:
    """Compile every Python file with checked-hash pycs, as the interpreter the copy runs with would name them."""
    import py_compile
    for py in sorted(folder.rglob("*.py")):
        try:
            py_compile.compile(str(py), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        except py_compile.PyCompileError as e:
            raise OSError(f"cannot compile {py}: {e}") from e


def _lock(folder: Path) -> None:
    """No file or folder in the copy writable by anyone but its owner (the administrator who made it)."""
    if os.name == "nt":
        return  # Program Files: only administrators may write there, and what is made inside inherits that
    for d, dirs, files in os.walk(folder):
        os.chmod(d, 0o755)
        for f in files:
            p = os.path.join(d, f)
            os.chmod(p, 0o755 if os.stat(p).st_mode & 0o111 else 0o644)


def _manifest(folder: Path) -> dict:
    files = {}
    for p in sorted(folder.rglob("*")):
        if not p.is_file() or p.name == MANIFEST:
            continue
        st = p.stat()
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        files[p.relative_to(folder).as_posix()] = {"sha256": h.hexdigest(), "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    return {"version": __version__, "files": files}


def install(item: dict) -> dict:
    """Make the copy the plan describes. Written next to where it goes and renamed into place, so a hook never runs a
    half-made copy; older copies are taken away once this one is in place."""
    dest: Path = item["path"]
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / f".{dest.name}.new-{os.getpid()}"
    if tmp.exists():
        shutil.rmtree(tmp)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", MANIFEST)
    if item["copy_kind"] == "standalone":
        shutil.copytree(item["source"], tmp, ignore=ignore)
    else:
        shutil.copytree(item["source"], tmp / "verfy", ignore=ignore)
        _compile(tmp / "verfy")
    (tmp / MANIFEST).write_text(json.dumps(_manifest(tmp), indent=1) + "\n", "utf-8")
    _lock(tmp)
    if os.name != "nt":
        os.chmod(tmp / MANIFEST, 0o644)
    old = None
    if dest.exists():
        old = parent / f".{dest.name}.old-{os.getpid()}"
        os.replace(dest, old)
    os.replace(tmp, dest)
    import re
    # 0.79.0: only older copies (a version's folder, or one this left half made); nothing else that may live here
    stale = [x for x in parent.iterdir() if x.is_dir() and x.name != dest.name
             and (re.fullmatch(r"\d+\.\d+\.\d+(?:[.\w+-]*)", x.name) or re.match(r"^\.[\w.+-]+\.(?:new|old)-\d+$", x.name))]
    for p in [old, *stale]:
        if p is not None and p.exists():
            shutil.rmtree(p, onerror=_force)
    if os.name != "nt":
        os.chmod(parent, 0o755)
    item["done"] = True
    return item


def _force(func, path, _exc) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def remove(platform: str, root: Path | None = None) -> bool:
    """`verfy setup --system --undo`: take every administrator's copy away."""
    b = base(platform, root)
    if not b.exists():
        return False
    shutil.rmtree(b, onerror=_force)
    return True
