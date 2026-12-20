"""The seal on your own policy files (0.80.0).

`~/.verfy/policy.json` (and the team policy `verfy team pull` saves) used to be taken as written. An outside test of
0.79.0 had an agent put together the path from pieces of an environment variable and switch the policy to
`"mode": "observe"`; the next `rm -rf ~` went through. Now a policy file loosens Verfy only when it is exactly the file
one of Verfy's own commands left there: each command that changes it seals it with an HMAC under a secret in Verfy's
folder (`seal.key`, which agents may not read). A file changed any other way is read the way a policy that came with a
clone is read (policy.tighten): what makes Verfy stricter applies, nothing that loosens it, until a person runs
`verfy policy seal` at a terminal.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from ._util import verfy_home

KEY = "seal.key"
SEAL = "policy.seal"


def files(home: Path | None = None) -> list[Path]:
    home = home or verfy_home()
    return [home / "policy.json", home / "team" / "policy.json"]


def _digest(path: Path) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def _key(home: Path, make: bool) -> bytes | None:
    p = home / KEY
    try:
        raw = p.read_bytes()
        if len(raw) == 32:
            return raw
    except OSError:
        pass
    if not make:
        return None
    raw = secrets.token_bytes(32)
    home.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return raw


def _mac(key: bytes, path: Path, digest: str) -> str:
    return hmac.new(key, f"{path.name}|{path.parent.name}|{digest}".encode(), hashlib.sha256).hexdigest()


def _seals(home: Path) -> dict:
    try:
        data = json.loads((home / SEAL).read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def seal(paths: list[Path] | None = None, home: Path | None = None) -> None:
    """Seal these policy files as they are now (a file that is not there loses its seal)."""
    from .fileio import atomic_write
    home = home or verfy_home()
    key = _key(home, True)
    data = _seals(home)
    for p in paths or files(home):
        d = _digest(p)
        k = str(Path(p).resolve())
        if d is None:
            data.pop(k, None)
        else:
            data[k] = _mac(key, Path(p), d)
    atomic_write(home / SEAL, json.dumps(data, indent=2) + "\n", mode=0o600)


def sealed(path: Path, home: Path | None = None) -> bool:
    home = home or verfy_home()
    key = _key(home, False)
    d = _digest(path)
    if key is None or d is None:
        return False
    want = _seals(home).get(str(Path(path).resolve()))
    return isinstance(want, str) and hmac.compare_digest(want, _mac(key, Path(path), d))


def snapshot(home: Path | None = None) -> dict[str, str | None]:
    return {str(p): _digest(p) for p in files(home)}


def reseal_changed(before: dict[str, str | None], home: Path | None = None) -> None:
    """After one of Verfy's own commands: seal the policy files it changed while it ran. A file changed before the command
    started (by an agent, then `verfy status` to bless it) is not sealed by this."""
    try:
        changed = [Path(p) for p, d in before.items() if _digest(Path(p)) != d]
        if changed:
            seal(changed, home)
    except OSError:
        pass
