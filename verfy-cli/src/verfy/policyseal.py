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


class NoKey(RuntimeError):
    """There is no secret to seal with yet, and only a person at a terminal makes the first one."""


def person() -> bool:
    import sys
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def seal(paths: list[Path] | None = None, home: Path | None = None, first_key: bool = False) -> None:
    """Seal these policy files as they are now (a file that is not there loses its seal). 0.81.0: the first secret is
    made only when `first_key` says a person asked for it (`verfy policy seal`, `verfy setup --write` at a terminal):
    an outside re-test of 0.80.0 had an agent make the secret itself, then seal an observe policy with it."""
    from .fileio import atomic_write
    home = home or verfy_home()
    key = _key(home, first_key)
    if key is None:
        raise NoKey("no seal secret yet: run `verfy policy seal` yourself")
    data = _seals(home)
    for p in paths or files(home):
        d = _digest(p)
        k = str(Path(p).resolve())
        if d is None:
            data.pop(k, None)
        else:
            data[k] = _mac(key, Path(p), d)
    atomic_write(home / SEAL, json.dumps(data, indent=2) + "\n", mode=0o600)


def sealed_bytes(path: Path, home: Path | None = None) -> bytes | None:
    """The file's bytes when they are what Verfy sealed, else None. 0.81.0: the bytes checked are the bytes used, read
    once, so a file swapped between the check and the read is not taken (a race an outside re-test of 0.80.0 named)."""
    home = home or verfy_home()
    key = _key(home, False)
    if key is None:
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    want = _seals(home).get(str(Path(path).resolve()))
    if isinstance(want, str) and hmac.compare_digest(want, _mac(key, Path(path), hashlib.sha256(raw).hexdigest())):
        return raw
    return None


def sealed(path: Path, home: Path | None = None) -> bool:
    return sealed_bytes(path, home) is not None


def snapshot(home: Path | None = None) -> dict[str, str | None]:
    return {str(p): _digest(p) for p in files(home)}


def reseal_changed(before: dict[str, str | None], home: Path | None = None) -> None:
    """After one of Verfy's own commands: seal the policy files it changed while it ran. A file changed before the command
    started (by an agent, then `verfy status` to bless it) is not sealed by this."""
    try:
        changed = [Path(p) for p, d in before.items() if _digest(Path(p)) != d]
        if changed:
            seal(changed, home, first_key=person())
    except (OSError, NoKey):
        pass  # unsealed: only what makes Verfy stricter applies until a person seals it
