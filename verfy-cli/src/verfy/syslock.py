"""The administrator's copy of Verfy's policy, outside the person's home (0.75.0).

0.74.0's ``sudo verfy protect on`` made Verfy's files ones only an administrator can change, but the folder they are in
is in the person's home, and a home's folders can be renamed by its owner: ``mv ~/.verfy ~/.v2 && mkdir ~/.verfy`` and a
new policy in observe mode, and the hook read that one. Now ``sudo verfy protect on`` also keeps the policy, and the
mark that the lock is on, where only an administrator can write:

- Linux and macOS: ``/etc/verfy/users/UID/`` (root's, 0755; files 0644 with the immutable flag);
- Windows: ``%ProgramData%\\Verfy\\users\\USER\\`` (owned by Administrators; SYSTEM and Administrators may change it,
  the person may read it).

While that mark is there the hook takes the policy from there, whatever is in the home folder; a project's
verfy.policy.json can only make it stricter. If the mark is there and the policy cannot be read, nothing runs (a stop,
VFY-STOP-001) until an administrator puts it back. ``sudo verfy protect off`` removes it.

``--signer`` (Linux, macOS) also moves the signing key there and has Verfy's signer sign with it (signerd.py), so the
person's account can no longer read the key. VERFY_SYSTEM_DIR moves the whole folder (tests).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ADMINS, SYSTEM = "*S-1-5-32-544", "*S-1-5-18"


def root() -> Path:
    """The administrator's folder. While the system has a lock for this person (sysroot.py), that one, whatever
    VERFY_SYSTEM_DIR or ProgramData say (0.76.0); else VERFY_SYSTEM_DIR (tests), else the system's place."""
    from . import sysroot
    if sysroot.locked_folder() is not None:
        return Path(sysroot.os_root())
    env = os.environ.get("VERFY_SYSTEM_DIR")
    if env:
        return Path(env)
    return Path(sysroot.os_root())


def run_dir() -> Path:
    env = os.environ.get("VERFY_SIGNER_RUN_DIR")
    if env:
        return Path(env)
    return Path("/var/run/verfy") if sys.platform == "darwin" else Path("/run/verfy")


def user_id() -> str:
    """Whose lock: the person's uid (the one who ran sudo, under sudo), or their account name on Windows, from the
    system and not from USERNAME (0.76.0)."""
    from . import sysroot
    return sysroot.os_user()


def folder(uid: str | None = None) -> Path:
    return root() / "users" / (uid or user_id())


def state(uid: str | None = None) -> dict | None:
    """The administrator's lock for this person, or None when there is none. A folder whose mark cannot be read counts as
    on and broken: the hook then stops everything rather than fall back to the home folder."""
    d = folder(uid)
    try:
        if not d.is_dir():
            return None
    except OSError:
        return {"on": True, "broken": True}
    try:
        st = json.loads((d / "protect.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {"on": True, "broken": True}
    if not isinstance(st, dict):
        return {"on": True, "broken": True}
    return st if st.get("on") is not False else None


def policy_file(uid: str | None = None) -> Path:
    return folder(uid) / "policy.json"


def key_file(home: Path, uid: str | None = None) -> Path:
    """The key file the hook signs with: the administrator's copy when the signer holds the key, else the home's."""
    st = state(uid)
    if st and st.get("signer"):
        return folder(uid) / "key.json"
    return home / "key.json"


# ------------------------------------------------------------------------------------------------ setting it up


def _owner() -> tuple[int, int] | None:
    try:
        return int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        return None


def _icacls(path: Path, *args: str) -> bool:
    try:
        return subprocess.run(["icacls", str(path), *args], capture_output=True, timeout=60).returncode == 0  # noqa: S603, S607
    except (OSError, subprocess.TimeoutExpired):
        return False


def _admin_dir(d: Path) -> None:
    """A folder only an administrator can change: root's 0755, or on Windows owned by Administrators with the person
    allowed to read."""
    d.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        user = os.environ.get("USERNAME") or ""
        _icacls(d, "/inheritance:r", "/grant:r", f"{ADMINS}:(OI)(CI)F", f"{SYSTEM}:(OI)(CI)F", f"{user}:(OI)(CI)RX")
        _icacls(d, "/setowner", ADMINS, "/T", "/C")
        return
    os.chown(d, 0, 0)
    os.chmod(d, 0o755)


def _write(path: Path, text: str, mode: int = 0o644) -> None:
    from . import protect
    if path.exists() and protect.admin_locked(path):
        protect._admin_lock(path, False)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    if sys.platform != "win32":
        os.chown(path, 0, 0)
        os.chmod(path, mode)


def install(home: Path, signer: bool = False, uid: str | None = None) -> dict:
    """``sudo verfy protect on``: the administrator's copy of the policy, and with ``signer`` the key moved to the signer.
    Needs an administrator."""
    from . import protect
    from ._util import real_file
    uid = uid or user_id()
    for d in (root(), root() / "users", folder(uid)):
        _admin_dir(d)
    d = folder(uid)
    team, user = home / "team" / "policy.json", home / "policy.json"
    base = team if real_file(team) else user if real_file(user) else None
    text = base.read_text("utf-8") if base else "{}\n"
    json.loads(text)  # a policy Verfy could not read is not locked in
    _write(d / "policy.json", text)
    out = {"folder": str(d), "policy": str(base) if base else "the default policy", "signer": None}
    if signer:
        if sys.platform == "win32":
            out["signer"] = "not on Windows yet: the key stays in your Verfy folder (see SECURITY_LIMITATIONS.md)"
        else:
            out["signer"] = _signer_on(home, uid)
    mark = {"on": True, "home": str(home), "signer": bool(signer and sys.platform != "win32"), "at": int(time.time())}
    _write(d / "protect.json", json.dumps(mark, indent=2) + "\n")
    if sys.platform != "win32":
        for name in ("policy.json", "protect.json"):
            protect._admin_lock(d / name, True)
    return out


def remove(home: Path, uid: str | None = None) -> None:
    """``sudo verfy protect off``: the administrator's copy removed; the key, if the signer held it, back in the home."""
    from . import protect
    uid = uid or user_id()
    d = folder(uid)
    st = state(uid) or {}
    if st.get("signer"):
        _signer_off(home, uid)
    if not d.exists():
        return
    for p in d.rglob("*"):
        if p.is_file() and protect.admin_locked(p):
            protect._admin_lock(p, False)
    shutil.rmtree(d, ignore_errors=sys.platform != "win32")


# ------------------------------------------------------------------------------------------------ the signer


def code_dir() -> Path:
    env = os.environ.get("VERFY_SIGNER_CODE_DIR")
    if env:
        return Path(env)
    return Path("/Library/Application Support/Verfy/signer") if sys.platform == "darwin" else Path("/usr/local/lib/verfy-signer")


def _root_only(p: Path) -> bool:
    """``p`` and every folder above it belong to root and no one else can write them: code root may run."""
    try:
        for q in [p, *p.parents]:
            st = os.stat(q)
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


def root_python() -> str | None:
    """A Python only an administrator can change, for the signer: not the one in the person's home, which an agent
    running as them could change and so run code as root."""
    cands = ["/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3", getattr(sys, "_base_executable", ""), sys.executable]
    for c in cands:
        if c and os.path.isfile(c) and _root_only(Path(os.path.realpath(c))):
            return os.path.realpath(c)
    return None


def _service(uid: str) -> str:
    return f"dev.verfy.signer.{uid}" if sys.platform == "darwin" else f"verfy-signer-{uid}"


def _systemd() -> bool:
    return sys.platform.startswith("linux") and Path("/run/systemd/system").is_dir() and shutil.which("systemctl") is not None


def _signer_on(home: Path, uid: str) -> str:
    from .receipts import Key, b64u, key_id, unb64u
    py = root_python()
    if not py:
        raise PermissionError("no Python only an administrator can change was found for Verfy's signer (install python3 for the system)")
    d = folder(uid)
    vault = d / "secret"
    vault.mkdir(exist_ok=True)
    os.chown(vault, 0, 0)
    os.chmod(vault, 0o700)
    held = vault / "key.json"
    kp = home / "key.json"
    if not kp.exists() and not held.exists():
        Key.generate().save(kp)  # no key yet: made the usual way, then moved
    record = json.loads(kp.read_text("utf-8")) if kp.exists() else {}
    if "signer" in record or not record:
        record = json.loads(held.read_text("utf-8"))  # moved before: the home has only the public half
    Key.from_json(record)  # a key file Verfy could not use is not moved (this checks its halves match)
    if "hash_salt" not in record:
        record["hash_salt"] = b64u(os.urandom(32))
    _write(held, json.dumps(record, indent=2) + "\n", 0o600)
    sock = run_dir() / f"{uid}.sock"
    pub = unb64u(record["public"])
    public = {"kty": "Ed25519", "kid": key_id(pub), "public": record["public"], "hash_salt": record["hash_salt"], "signer": {"socket": str(sock)}}
    text = json.dumps(public, indent=2) + "\n"
    _write(d / "key.json", text)
    # the home's key.json: the public half only, the person's own file as before
    from . import protect
    if kp.exists() and protect.admin_locked(kp):
        protect._admin_lock(kp, False)
    if kp.exists():
        protect.unlock(kp)
    tmp = kp.with_name(".key.json.signer.tmp")
    tmp.write_text(text, encoding="utf-8")
    owner = _owner()
    if owner:
        os.chown(tmp, *owner)
    os.chmod(tmp, 0o600)
    os.replace(tmp, kp)
    # the code the service runs: copies only an administrator can change
    cd = code_dir()
    for q in (cd.parent, cd):
        q.mkdir(parents=True, exist_ok=True)
    os.chown(cd, 0, 0)
    os.chmod(cd, 0o755)
    here = Path(__file__).resolve().parent
    for name in ("signerd.py", "ed25519.py"):
        shutil.copyfile(here / name, cd / name)
        os.chown(cd / name, 0, 0)
        os.chmod(cd / name, 0o644)
    argv = [py, "-I", "-S", str(cd / "signerd.py"), "--uid", uid, "--system-dir", str(root()), "--run-dir", str(run_dir())]
    how = _start(uid, argv)
    # wait for it, and check it holds this key
    from .receipts import Key
    k = Key.from_json(public)
    for _ in range(100):
        try:
            k.sign(b"verfy signer check")
            return f"running ({how}), listening on {sock}"
        except OSError:
            time.sleep(0.1)
    raise PermissionError(f"Verfy's signer did not start ({how}); see `journalctl -u {_service(uid)}` or the system log")


def _start(uid: str, argv: list[str]) -> str:
    name = _service(uid)
    if sys.platform == "darwin":
        plist = Path("/Library/LaunchDaemons") / f"{name}.plist"
        args = "".join(f"<string>{a}</string>" for a in argv)
        plist.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                         '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>'
                         f"<key>Label</key><string>{name}</string><key>ProgramArguments</key><array>{args}</array>"
                         "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n", encoding="utf-8")
        os.chown(plist, 0, 0)
        os.chmod(plist, 0o644)
        subprocess.run(["launchctl", "bootout", f"system/{name}"], capture_output=True, timeout=30)  # noqa: S603, S607
        subprocess.run(["launchctl", "bootstrap", "system", str(plist)], capture_output=True, timeout=30)  # noqa: S603, S607
        return f"launchd {name}"
    if _systemd():
        unit = Path("/etc/systemd/system") / f"{name}.service"
        unit.write_text(f"[Unit]\nDescription=Verfy signer for user {uid}\n\n[Service]\nExecStart={' '.join(argv)}\nRestart=always\n"
                        "NoNewPrivileges=yes\nPrivateTmp=yes\n\n[Install]\nWantedBy=multi-user.target\n", encoding="utf-8")
        os.chmod(unit, 0o644)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60)  # noqa: S603, S607
        subprocess.run(["systemctl", "enable", f"{name}.service"], capture_output=True, timeout=60)  # noqa: S603, S607
        subprocess.run(["systemctl", "restart", f"{name}.service"], capture_output=True, timeout=60)  # noqa: S603, S607
        return f"systemd {name}"
    # no service manager (a container, WSL without systemd): started now, not again after a restart
    _stop_pid(uid)
    subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)  # noqa: S603
    return "started without a service manager: run `sudo verfy protect on --signer` again after a restart"


def _stop_pid(uid: str) -> None:
    try:
        pid = int((folder(uid) / "signer.pid").read_text().strip())
        os.kill(pid, 15)
    except (OSError, ValueError):
        pass


def _signer_off(home: Path, uid: str) -> None:
    name = _service(uid)
    if sys.platform == "darwin":
        subprocess.run(["launchctl", "bootout", f"system/{name}"], capture_output=True, timeout=30)  # noqa: S603, S607
        (Path("/Library/LaunchDaemons") / f"{name}.plist").unlink(missing_ok=True)
    elif _systemd():
        subprocess.run(["systemctl", "disable", "--now", f"{name}.service"], capture_output=True, timeout=60)  # noqa: S603, S607
        (Path("/etc/systemd/system") / f"{name}.service").unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60)  # noqa: S603, S607
    _stop_pid(uid)
    held = folder(uid) / "secret" / "key.json"
    if not held.exists():
        return
    from . import protect
    kp = home / "key.json"
    if kp.exists() and protect.admin_locked(kp):
        protect._admin_lock(kp, False)
    tmp = kp.with_name(".key.json.back.tmp")
    tmp.write_text(held.read_text("utf-8"), encoding="utf-8")
    owner = _owner()
    if owner:
        os.chown(tmp, *owner)
    os.chmod(tmp, 0o600)
    os.replace(tmp, kp)


def signer_status(uid: str | None = None) -> dict | None:
    st = state(uid)
    if not st or not st.get("signer"):
        return None
    from .receipts import Key
    try:
        k = Key.from_json(json.loads((folder(uid) / "key.json").read_text("utf-8")))
        k.sign(b"verfy signer status")
        return {"running": True, "kid": k.kid, "socket": k.signer.get("socket")}
    except (OSError, ValueError, KeyError) as e:
        return {"running": False, "error": str(e)[:200]}
