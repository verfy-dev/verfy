"""The file journal and ``verfy undo`` (0.68.0): put back what an agent changed or deleted.

Before an agent's call that writes, edits, moves or deletes files runs (a file tool's write, ``rm``, ``mv``, ``cp``,
``sed -i``, a redirect into a file), the hook copies each file it names as it is now into ``~/.verfy/journal``, with
its SHA-256, or notes that it did not exist yet. ``verfy undo`` lists those changes by session and puts the files
back: each file to the state it had before the session's first change to it, a folder deleted with ``rm -r`` with its
files; a file the agent created is removed only with ``--remove-new``. It shows what it would do first and does it
only with ``--yes``, since a file changed by a person after the agent would be put back too.

Limits, by design: only files the call names are kept, so a program that writes files it does not name on its command
line (a build, a script) is not journaled; a file over 20 MB, a folder of over 5,000 files or 100 MB, and anything
outside the project and the home folder are not kept. Nothing outside this computer can be undone: a message sent, a
payment made, a push or a database change. ``"journal": "off"`` in the policy turns it off. Entries are kept 7 days.

``verfy run --snapshot`` (0.69.0) keeps the whole folder before the command starts, so what a build or a script
writes without naming it is put back too: every file to its state before the run, files the run deleted brought
back, files it made removed with ``--remove-new``. Files are cloned where the file system can (FICLONE on Btrfs and
XFS, clonefile on APFS: no extra space until a file changes) and copied elsewhere; no administrator is needed. Up to
20,000 files and 2 GB; a larger folder is refused before the command runs, not half kept.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

MAX_FILE = 20 * 1024 * 1024
MAX_TREE_FILES = 5000
MAX_TREE_BYTES = 100 * 1024 * 1024
KEEP = 7 * 86400
DIR = "journal"
SNAP_FILES = 20000
SNAP_BYTES = 2 * 1024 ** 3


class SnapshotError(Exception):
    pass


def _clone(src: Path, dst: Path) -> str:
    """Copy one file, sharing its blocks where the file system can: ``clone`` or ``copy``."""
    import sys
    try:
        if sys.platform.startswith("linux"):
            import fcntl
            with open(src, "rb") as a, open(dst, "wb") as b:
                fcntl.ioctl(b.fileno(), 0x40049409, a.fileno())  # FICLONE
            shutil.copystat(src, dst)
            return "clone"
        if sys.platform == "darwin":
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.clonefile(os.fsencode(src), os.fsencode(dst), 0) == 0:
                return "clone"
    except (OSError, AttributeError, ImportError):
        try:
            dst.unlink()
        except OSError:
            pass
    shutil.copy2(src, dst)
    return "copy"


def _walk(root: Path) -> list[Path]:
    """Every file and link under ``root``, without following links to folders; ``~/.verfy`` is never in it."""
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not (d == ".verfy" and Path(dirpath) == Path.home())]
        for d in dirs:
            if os.path.islink(os.path.join(dirpath, d)):
                out.append(Path(dirpath, d))
        out += [Path(dirpath, f) for f in files]
    return out


def snapshot(home: Path, session: str, root: str, max_files: int = SNAP_FILES, max_bytes: int = SNAP_BYTES) -> dict:
    """Keep the whole folder ``root`` as it is now. Raises SnapshotError, before anything is kept, when it is too large
    or the journal would be inside it."""
    r = Path(root).resolve()
    jr = _root(home).resolve()
    if jr == r or r in jr.parents:
        raise SnapshotError(f"{r} holds Verfy's own journal; run it from the project folder")
    files = _walk(r)
    if len(files) > max_files:
        raise SnapshotError(f"{r} has over {max_files:,} files; a snapshot keeps up to {max_files:,} (run it from a smaller folder)")
    size = sum(f.lstat().st_size for f in files)
    if size > max_bytes:
        raise SnapshotError(f"{r} holds {size / 1024 ** 3:.1f} GB; a snapshot keeps up to {max_bytes / 1024 ** 3:.0f} GB")
    d = _root(home) / _sid(session)
    d.mkdir(parents=True, exist_ok=True)
    stamp = f"{time.time():.6f}".replace(".", "")
    tree = d / f"{stamp}.snap"
    manifest: dict[str, list] = {}
    methods = {"clone": 0, "copy": 0}
    for f in files:
        rel = f.relative_to(r).as_posix()
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        st = f.lstat()
        if os.path.islink(f):
            os.symlink(os.readlink(f), dst)
            manifest[rel] = ["link", os.readlink(f)]
            continue
        methods[_clone(f, dst)] += 1
        manifest[rel] = [st.st_size, st.st_mtime_ns]
    dirs = sorted({p.relative_to(r).as_posix() for p in r.rglob("*") if p.is_dir() and not p.is_symlink()})
    entry = {"path": str(r), "type": "snapshot", "existed": True, "blob": tree.name, "files": len(manifest),
             "bytes": size, "dirs": dirs, "manifest": manifest, "tool": "verfy run --snapshot", "at": round(time.time(), 3),
             "session": session[:80], "cloned": methods["clone"], "copied": methods["copy"]}
    (d / f"{stamp}.json").write_text(json.dumps(entry), "utf-8")
    return {"session": _sid(session), "files": len(manifest), "bytes": size, **methods}


def drop(home: Path, session: str) -> None:
    """Remove a journaled session (a snapshot taken for a run that never started)."""
    d = _root(home) / session
    if not (re.fullmatch(r"[0-9a-f]{16}", session) and d.is_dir()):
        d = _root(home) / _sid(session)
    if d.is_dir():
        shutil.rmtree(d, ignore_errors=True)


def _same(p: Path, want: list) -> bool:
    try:
        if want[0] == "link":
            return os.path.islink(p) and os.readlink(p) == want[1]
        st = p.lstat()
    except OSError:
        return False
    return not os.path.islink(p) and p.is_file() and st.st_size == want[0] and st.st_mtime_ns == want[1]


def _restore_snapshot(e: dict, remove_new: bool, dry_run: bool) -> dict:
    r = Path(e["path"])
    tree = Path(e["_dir"]) / e["blob"]
    manifest = e.get("manifest") or {}
    changed = [rel for rel, want in manifest.items() if not _same(r / rel, want)]
    now = {f.relative_to(r).as_posix() for f in _walk(r)} if r.is_dir() else set()
    new = sorted(now - set(manifest))
    gone_dirs = [x for x in e.get("dirs") or [] if not (r / x).is_dir()]
    if not dry_run:
        for rel in changed:
            dst, src = r / rel, tree / rel
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            elif dst.exists() or dst.is_symlink():
                dst.unlink()
            dst.parent.mkdir(parents=True, exist_ok=True)
            if manifest[rel][0] == "link":
                os.symlink(manifest[rel][1], dst)
            else:
                shutil.copy2(src, dst)
        for x in gone_dirs:
            (r / x).mkdir(parents=True, exist_ok=True)
        if remove_new:
            for rel in new:
                p = r / rel
                if p.is_symlink() or p.is_file():
                    p.unlink()
            keep = set(e.get("dirs") or [])
            for p in sorted((q for q in r.rglob("*") if q.is_dir() and not q.is_symlink()), key=lambda q: -len(q.parts)):
                if p.relative_to(r).as_posix() not in keep and not any(p.iterdir()):
                    p.rmdir()
    why = f"{len(changed)} file(s) put back, " + (f"{len(new)} made by the run removed" if remove_new else
                                                   f"{len(new)} made by the run kept (--remove-new removes them)")
    return {"path": str(r), "action": "restore snapshot", "why": why, "changed": changed, "new": new}


def _root(home: Path) -> Path:
    return home / DIR


def _sid(session: str) -> str:
    return hashlib.sha256(session.encode("utf-8")).hexdigest()[:16]


def _sha(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def targets(action: dict, decision: dict, cwd: str) -> list[str]:
    """The files a call would change or delete, as absolute paths."""
    from .precheck import _written, operands, parse_shell
    from .scripts import _shell_text
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    kind = str(decision.get("kind") or "")
    out: list[str] = []
    if kind in ("file_write", "file_delete"):
        for k in ("file_path", "path", "notebook_path", "filename", "destination", "dest", "target"):
            if isinstance(args.get(k), str) and args[k]:
                out.append(args[k])
    elif kind == "shell":
        here = cwd
        for s in parse_shell(_shell_text(args)):
            name, a = s["name"], s["args"]
            if s["depth"] == 0 and name == "cd":
                ops = operands(a)
                if ops:
                    here = ops[0] if os.path.isabs(os.path.expanduser(ops[0])) else os.path.join(here, ops[0])
                continue
            written = [w for w in _written(s)]
            ops = operands(a)
            if name in ("rm", "rmdir", "unlink", "shred", "truncate", "del", "erase", "Remove-Item", "ri"):
                written += ops
            elif name in ("mv", "move", "Move-Item"):
                written += ops  # the sources disappear and the destination is replaced
            elif name in ("cp", "copy", "Copy-Item", "install") and ops:
                written.append(ops[-1])
            elif name in ("sed", "perl") and any(x == "-i" or x.startswith("-i") for x in a):
                written += [o for o in ops if not re.match(r"^(?:s|y)?[/|#].*", o) and os.path.splitext(o)[1]]
            for w in written:
                if isinstance(w, str) and w and not w.startswith("-") and "$" not in w and "*" not in w:
                    out.append(w if os.path.isabs(os.path.expanduser(w)) else os.path.join(here, w))
    seen: list[str] = []
    for p in out:
        full = os.path.normpath(os.path.abspath(os.path.expanduser(p)))
        if full not in seen:
            seen.append(full)
    return seen


def _inside(path: str, roots: list[str]) -> bool:
    p = os.path.normcase(os.path.realpath(path))
    return any(p == os.path.normcase(os.path.realpath(r)) or p.startswith(os.path.normcase(os.path.realpath(r)) + os.sep) for r in roots)


def capture(home: Path, session: str, checked: list[tuple[dict, dict]], policy: dict, cwd: str | None, tool: str = "") -> int:
    """Journal what these calls would change; the number of paths kept. Never raises."""
    if str(policy.get("journal", "on")) == "off" or not session:
        return 0
    workspace = str(policy.get("workspace") or cwd or os.getcwd())
    roots = [workspace, str(Path.home())]
    kept = 0
    try:
        for action, decision in checked:
            if decision.get("verdict") == "deny":
                continue
            for path in targets(action, decision, cwd or workspace):
                if not _inside(path, roots) or _inside(path, [str(home)]):
                    continue
                if _keep(home, session, path, str(action.get("tool") or tool)):
                    kept += 1
    except Exception:  # noqa: BLE001 - the journal must never stop or slow an allowed call by failing
        return kept
    return kept


def _keep(home: Path, session: str, path: str, tool: str) -> bool:
    d = _root(home) / _sid(session)
    d.mkdir(parents=True, exist_ok=True)
    stamp = f"{time.time():.6f}".replace(".", "")
    entry: dict[str, Any] = {"path": path, "tool": tool[:80], "at": round(time.time(), 3), "session": session[:80]}
    p = Path(path)
    if p.is_file():
        if p.stat().st_size > MAX_FILE:
            return False
        blob = d / f"{stamp}.blob"
        shutil.copy2(p, blob)
        entry.update({"type": "file", "existed": True, "sha256": _sha(blob), "blob": blob.name})
    elif p.is_dir():
        files = [f for f in p.rglob("*") if f.is_file()]
        if len(files) > MAX_TREE_FILES or sum(f.stat().st_size for f in files) > MAX_TREE_BYTES:
            return False
        tree = d / f"{stamp}.tree"
        shutil.copytree(p, tree, symlinks=True)
        entry.update({"type": "dir", "existed": True, "blob": tree.name, "files": len(files)})
    else:
        entry.update({"type": "file", "existed": False})
    (d / f"{stamp}.json").write_text(json.dumps(entry), "utf-8")
    return True


def entries(home: Path, session: str | None = None) -> list[dict]:
    """Journal entries, newest first, with their session folder."""
    out = []
    root = _root(home)
    if not root.is_dir():
        return out
    for d in root.iterdir():
        if not d.is_dir() or (session and d.name != _sid(session) and d.name != session):
            continue
        for f in d.glob("*.json"):
            try:
                e = json.loads(f.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            e["_dir"], e["_id"] = str(d), f.stem
            out.append(e)
    out.sort(key=lambda e: e.get("_id", ""), reverse=True)
    return out


def sessions(home: Path) -> list[dict]:
    """Each journaled session: its folder id, the session it names, how many changes, when the last one was."""
    by: dict[str, dict] = {}
    for e in entries(home):
        k = Path(e["_dir"]).name
        s = by.setdefault(k, {"id": k, "session": e.get("session", ""), "changes": 0, "last": 0.0})
        s["changes"] += 1
        s["last"] = max(s["last"], float(e.get("at") or 0))
    return sorted(by.values(), key=lambda s: -s["last"])


def undo(home: Path, session: str, last: int | None = None, remove_new: bool = False, dry_run: bool = False) -> list[dict]:
    """Put files back to their state before the session's first journaled change; what was done (or would be, with
    ``dry_run``) to each path. ``last``: only the newest N changes are undone."""
    todo = entries(home, session)
    if last is not None:
        todo = todo[:last]
    done = []
    # 0.69.0: a snapshot of a folder is its state before the run: entries inside it from after it are covered by it
    snaps: dict[str, dict] = {}
    for e in reversed(todo):
        if e.get("type") == "snapshot":
            snaps.setdefault(e["path"], e)
    for e in snaps.values():
        done.append(_restore_snapshot(e, remove_new, dry_run))

    def covered(e: dict) -> bool:
        return any(_inside(e["path"], [root]) and float(s.get("at") or 0) <= float(e.get("at") or 0) for root, s in snaps.items())
    # the earliest entry of a path is its state before the session touched it: undo restores to that
    earliest: dict[str, dict] = {}
    for e in reversed(todo):
        if e.get("type") != "snapshot" and not covered(e):
            earliest.setdefault(e["path"], e)
    for path, e in earliest.items():
        p = Path(path)
        action = "skip"
        why = ""
        if e.get("existed"):
            src = Path(e["_dir"]) / e["blob"]
            if e.get("type") == "dir":
                action = "restore folder"
                if not dry_run:
                    if p.exists() and p.is_dir():
                        shutil.rmtree(p)
                    shutil.copytree(src, p, symlinks=True)
            else:
                current = _sha(p) if p.is_file() else None
                if current == e.get("sha256"):
                    action, why = "skip", "already as it was"
                else:
                    action = "restore"
                    if not dry_run:
                        p.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, p)
        else:
            if p.exists() and remove_new:
                action = "remove (made by the agent)"
                if not dry_run:
                    shutil.rmtree(p) if p.is_dir() else p.unlink()
            elif p.exists():
                action, why = "keep", "made by the agent; --remove-new removes it"
        done.append({"path": path, "action": action, "why": why})
    return done


def prune(home: Path, now: float | None = None) -> int:
    now = now or time.time()
    removed = 0
    root = _root(home)
    if not root.is_dir():
        return 0
    for d in root.iterdir():
        for f in list(d.glob("*.json")):
            try:
                at = float(json.loads(f.read_text("utf-8")).get("at") or 0)
            except (OSError, ValueError):
                at = 0
            if now - at > KEEP:
                stem = f.stem
                for x in d.glob(stem + ".*"):
                    shutil.rmtree(x) if x.is_dir() else x.unlink(missing_ok=True)
                removed += 1
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()
    return removed
