"""``verfy preview``: how much a destructive operation would touch, before anyone approves it.

A person asked to approve "delete the build folder" or "DELETE FROM orders WHERE ..." approves better when they see how
much it reaches. This works it out without changing anything:

* a shell command with ``rm``: every file and folder each target would remove, and how many bytes;
* ``sql``: for a DELETE or UPDATE, the number of rows its WHERE matches, and for DROP or TRUNCATE the rows in the table,
  counted read-only in a SQLite database (``--db``).

It prints a SHA-256 of the exact operation, so the person can approve that operation and no other (a passkey approval
in Verfy Cloud binds the same way to the hash of the arguments). It is an estimate of the moment: files can be added and
rows can change before the operation runs.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import sqlite3
from pathlib import Path


def op_hash(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def rm_targets(command: str) -> list[str]:
    out: list[str] = []
    for seg in re.split(r"&&|\|\||;|\|", command):
        try:
            words = shlex.split(seg, posix=True)
        except ValueError:
            words = seg.split()
        if words and Path(words[0]).name in ("rm", "rmdir"):
            out += [w for w in words[1:] if not w.startswith("-")]
    return out


def preview_rm(command: str, cwd: Path, limit: int = 200_000) -> dict:
    targets = []
    for t in rm_targets(command):
        p = Path(os.path.expanduser(os.path.expandvars(t)))
        p = p if p.is_absolute() else cwd / p
        files = dirs = size = 0
        partial = False
        if p.is_file() or p.is_symlink():
            files, size = 1, p.lstat().st_size
        elif p.is_dir():
            for root, ds, fs in os.walk(p):
                dirs += len(ds)
                for f in fs:
                    files += 1
                    try:
                        size += (Path(root) / f).lstat().st_size
                    except OSError:
                        pass
                if files > limit:
                    partial = True
                    break
            dirs += 1
        targets.append({"target": t, "path": str(p), "exists": p.exists() or p.is_symlink(), "files": files, "folders": dirs, "bytes": size, "partial": partial})
    return {"kind": "rm", "op_sha256": op_hash(command), "targets": targets,
            "files": sum(t["files"] for t in targets), "folders": sum(t["folders"] for t in targets), "bytes": sum(t["bytes"] for t in targets)}


def preview_sql(db: Path, sql: str) -> dict:
    text = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", " ", sql).strip().rstrip(";")
    count_sql = None
    m = re.match(r"(?is)^delete\s+from\s+([\w.\"`\[\]]+)\s*(where\s+.+)?$", text)
    if m:
        count_sql, what = f"SELECT COUNT(*) FROM {m.group(1)} {m.group(2) or ''}", "rows deleted"
    m = m or re.match(r"(?is)^update\s+([\w.\"`\[\]]+)\s+set\s+.+?(\swhere\s+.+)?$", text)
    if count_sql is None and m:
        count_sql, what = f"SELECT COUNT(*) FROM {m.group(1)} {m.group(2) or ''}", "rows changed"
    m2 = re.match(r"(?is)^(?:drop\s+table(?:\s+if\s+exists)?|truncate(?:\s+table)?)\s+([\w.\"`\[\]]+)$", text)
    if count_sql is None and m2:
        count_sql, what = f"SELECT COUNT(*) FROM {m2.group(1)}", "rows lost"
    if count_sql is None:
        return {"kind": "sql", "op_sha256": op_hash(sql), "rows": None, "problems": ["only DELETE, UPDATE, DROP TABLE and TRUNCATE are previewed"]}
    if ";" in text:
        return {"kind": "sql", "op_sha256": op_hash(sql), "rows": None, "problems": ["one statement at a time"]}
    uri = Path(db).resolve().as_uri() + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            con.execute("PRAGMA query_only = ON")
            rows = con.execute(count_sql).fetchone()[0]
        finally:
            con.close()
    except sqlite3.Error as e:
        return {"kind": "sql", "op_sha256": op_hash(sql), "rows": None, "problems": [f"could not count: {e}"]}
    return {"kind": "sql", "op_sha256": op_hash(sql), "rows": rows, "what": what, "problems": []}
