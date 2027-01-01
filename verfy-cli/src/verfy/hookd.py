"""A hook that stays in memory (0.72.0): ``verfy hookd``.

An agent's hook runs ``verfy hook EVENT`` on every tool call, and each run starts Python and loads Verfy again. The
daemon loads it once and answers the hook from memory: ``verfy hook`` (entry.py) sends the call to it before loading
anything heavy, and only falls back to answering itself when the daemon is not there. The rules are the same code, in
the same order: the daemon runs the same hook function, one call at a time, with the caller's folder, its input bytes
and its ``VERFY_*`` and agents' environment variables.

Safety:
- the daemon listens only on this computer: a Unix socket in Verfy's folder (0600), or on Windows a loopback port;
- every request carries an HMAC-SHA256 with a secret only the person's own account can read (``hookd.state``, 0600),
  and every answer carries one back over the request's nonce, so another program on the port can neither get answers
  nor give them;
- a daemon from another Verfy version answers nothing and stops; it also stops when its files change (an update) or
  after six idle hours;
- anything wrong (no daemon, a timeout, an answer that does not check) and ``verfy hook`` answers the call itself, as
  before: the daemon makes the hook faster, never more permissive.

The client side (``hook``, ``call``) imports only what Python has loaded already plus ``socket``, so the hook does not
pay for JSON, regular expressions or OpenSSL before it knows whether the daemon answers.

``verfy hookd enable`` starts it and keeps it started (the first hook call after a reboot starts it again);
``disable``, ``status``, ``stop``.
"""

from __future__ import annotations

import io
import os
import sys

STATE = "hookd.state"
ENABLED = "hookd.enabled"
IDLE = 6 * 3600
MAX = 16 * 1024 * 1024
ENV_PREFIXES = ("VERFY_", "CLAUDE_", "CURSOR_", "GEMINI_", "CODEX_", "COPILOT_", "WINDSURF_", "DEVIN_", "KIRO_", "CLINE_",
                # 0.77.0: whether a person is there to answer (hook.unattended)
                "CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "CIRCLECI")
NOT_HANDLED = 254
MAGIC_Q, MAGIC_A = b"VFYQ1", b"VFYA1"


def _home() -> str:
    return os.environ.get("VERFY_HOME") or os.path.join(os.path.expanduser("~"), ".verfy")


# ---------------------------------------------------------------- framing and HMAC, with nothing to import

def _sha256():
    try:
        from _sha2 import sha256  # built in to CPython 3.12+, no OpenSSL to load
    except ImportError:
        from hashlib import sha256
    return sha256


def hmac256(key: bytes, msg: bytes) -> str:
    sha256 = _sha256()
    if len(key) > 64:
        key = sha256(key).digest()
    key = key.ljust(64, b"\0")
    inner = sha256(bytes(b ^ 0x36 for b in key) + msg).digest()
    return sha256(bytes(b ^ 0x5C for b in key) + inner).hexdigest()


def _same(a: str, b: str) -> bool:
    try:
        from _operator import _compare_digest
    except ImportError:
        from hmac import compare_digest as _compare_digest
    return _compare_digest(a.encode("ascii", "replace"), b.encode("ascii", "replace"))


def frame(fields: list[bytes]) -> bytes:
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def unframe(data: bytes, n: int) -> list[bytes]:
    out, i = [], 0
    for _ in range(n):
        if i + 4 > len(data):
            raise ValueError("short")
        k = int.from_bytes(data[i:i + 4], "big")
        out.append(data[i + 4:i + 4 + k])
        if len(out[-1]) != k:
            raise ValueError("short")
        i += 4 + k
    if i != len(data):
        raise ValueError("trailing bytes")
    return out


def _recv_all(conn, limit: int = MAX) -> bytes:
    chunks, size = [], 0
    while True:
        b = conn.recv(65536)
        if not b:
            break
        chunks.append(b)
        size += len(b)
        if size > limit:
            raise ValueError("too large")
    return b"".join(chunks)


def read_state(home: str) -> dict | None:
    try:
        with open(os.path.join(home, STATE), encoding="ascii") as f:
            version, kind, addr, token, pid = f.read().split("\n")[:5]
        return {"version": version, "unix": kind == "unix", "addr": addr, "token": bytes.fromhex(token), "pid": int(pid)}
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- the daemon

def _package_stamp() -> float:
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        return max(os.stat(os.path.join(here, n)).st_mtime for n in os.listdir(here) if n.endswith(".py"))
    except (OSError, ValueError):
        return 0.0


class Daemon:
    def __init__(self, home):
        import secrets
        import socket
        import threading
        import time
        from . import __version__
        self.home, self.version = str(home), __version__
        self.token = secrets.token_bytes(32)
        self.lock = threading.Lock()
        self.last = time.time()
        self.stamp = _package_stamp()
        self.stop = False
        self.unix = hasattr(socket, "AF_UNIX") and sys.platform != "win32"
        os.makedirs(self.home, exist_ok=True)
        if self.unix:
            self.addr = os.path.join(self.home, "hookd.sock")
            try:
                os.unlink(self.addr)
            except OSError:
                pass
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old = os.umask(0o177)
            try:
                self.sock.bind(self.addr)
            finally:
                os.umask(old)
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.bind(("127.0.0.1", 0))
            self.addr = str(self.sock.getsockname()[1])
        self.sock.listen(32)
        # 0.79.0: accept() blocks; a watchdog thread looks each second whether to stop and wakes it by connecting (on
        # Linux closing a listening socket from another thread does not wake a blocked accept()). An accept() with a
        # timeout made every answer on Windows wait for a tick of the clock: ~12-15 ms a call, more than the hook's work

    def write_state(self) -> None:
        from .fileio import atomic_write
        atomic_write(os.path.join(self.home, STATE),
                     "\n".join([self.version, "unix" if self.unix else "tcp", self.addr, self.token.hex(), str(os.getpid())]), mode=0o600)

    def wake(self) -> None:
        """Wake the accept() in serve() so it sees self.stop."""
        import socket
        s = socket.socket(socket.AF_UNIX if self.unix else socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(2)
            s.connect(self.addr if self.unix else ("127.0.0.1", int(self.addr)))
        except OSError:
            pass
        finally:
            s.close()

    def watch(self) -> None:
        import time
        checks = 0
        while not self.stop:
            time.sleep(1)
            checks += 1
            # the idle time each second, the package's files (an update) every 30 seconds
            if time.time() - self.last > IDLE or (checks % 30 == 0 and _package_stamp() != self.stamp):
                self.stop = True
                self.wake()  # a stop asked for by a caller wakes accept() itself (handle)

    def serve(self) -> int:
        import threading
        self.write_state()
        threading.Thread(target=self.watch, daemon=True).start()
        try:
            while not self.stop:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    break
                if self.stop:
                    conn.close()
                    break
                threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
        finally:
            self.close()
        return 0

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass
        st = read_state(self.home)
        if st and st["pid"] == os.getpid():
            try:
                os.unlink(os.path.join(self.home, STATE))
            except OSError:
                pass
        if self.unix:
            try:
                os.unlink(self.addr)
            except OSError:
                pass

    def handle(self, conn) -> None:
        import time
        try:
            conn.settimeout(120)
            data = _recv_all(conn)
            if not data.startswith(MAGIC_Q):
                return
            fields = unframe(data[len(MAGIC_Q):], 8)
            body, given = frame(fields[:7]), fields[7].decode("ascii", "replace")
            if not _same(given, hmac256(self.token, body)):
                return  # not ours: no answer at all
            version, op, nonce = (f.decode("utf-8") for f in fields[:3])
            if version != self.version:
                code, out, err = NOT_HANDLED, "", ""
                self.stop = True
            elif op == "stop":
                code, out, err = 0, "", ""
                self.stop = True
            elif op == "ping":
                code, out, err = 0, self.version, ""
            else:
                argv = fields[3].decode("utf-8").split("\0")
                cwd = fields[4].decode("utf-8")
                env = dict(x.split("=", 1) for x in fields[5].decode("utf-8").split("\0") if "=" in x)
                code, out, err = self.run(argv, cwd, env, fields[6])
            answer = frame([str(code).encode(), out.encode("utf-8"), err.encode("utf-8")])
            conn.sendall(MAGIC_A + answer + frame([hmac256(self.token, nonce.encode() + answer).encode()]))
        except (OSError, ValueError, UnicodeDecodeError):
            pass
        finally:
            self.last = time.time()
            try:
                conn.close()
            except OSError:
                pass
            if self.stop:
                self.wake()

    def run(self, argv: list[str], cwd: str, env: dict, stdin: bytes) -> tuple[int, str, str]:
        if len(argv) != 2 or argv[0] != "hook":
            return NOT_HANDLED, "", ""
        env = {k: v for k, v in env.items() if k.startswith(ENV_PREFIXES)}
        with self.lock:
            saved_env = {k: v for k, v in os.environ.items() if k.startswith(ENV_PREFIXES)}
            saved_cwd = os.getcwd()
            saved_io = sys.stdin, sys.stdout, sys.stderr
            out, err = io.StringIO(), io.StringIO()
            try:
                for k in saved_env:
                    os.environ.pop(k, None)
                os.environ.update(env)
                if cwd and os.path.isdir(cwd):
                    os.chdir(cwd)
                # the caller's bytes as they came, so the hook decodes them as it would there (hook.read_input)
                sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
                sys.stdout, sys.stderr = out, err
                from . import hookenv
                try:
                    code = hookenv.run(argv[1])
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else 1
                if code is None:
                    code = NOT_HANDLED
            except Exception:  # noqa: BLE001 - the caller answers it itself
                code = NOT_HANDLED
            finally:
                sys.stdin, sys.stdout, sys.stderr = saved_io
                for k in [k for k in os.environ if k.startswith(ENV_PREFIXES)]:
                    os.environ.pop(k, None)
                os.environ.update(saved_env)
                try:
                    os.chdir(saved_cwd)
                except OSError:
                    pass
        if code == NOT_HANDLED:
            return NOT_HANDLED, "", ""
        return int(code), out.getvalue(), err.getvalue()


# ---------------------------------------------------------------- the client (entry.py), kept light

_UNREACHED: dict | None = None  # 0.79.0: the state of a daemon the last call() could not connect to


def _forget(home: str, st: dict) -> None:
    """Take away the state a daemon left when it ended without doing so itself (killed, the computer restarted), if
    it is still that daemon's: until then every hook call waited for a connection that never came, and no new daemon
    was started (0.79.0)."""
    try:
        if read_state(home) == st:
            os.unlink(os.path.join(home, STATE))
    except OSError:
        pass


def _alive(pid: int) -> bool:
    """Windows: whether the process is running, through _winapi (part of Python, nothing to load)."""
    try:
        import _winapi
        h = _winapi.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    except (ImportError, OSError):
        return False
    try:
        return _winapi.GetExitCodeProcess(h) == 259  # STILL_ACTIVE
    except OSError:
        return False
    finally:
        _winapi.CloseHandle(h)


def call(home: str, argv: list[str], stdin: bytes, *, op: str = "hook", timeout: float = 120.0) -> dict | None:
    """The daemon's answer, checked; None when there is no daemon or its answer cannot be trusted."""
    import _socket as socket  # 0.79.0: the C module alone; socket.py loads enum and more, ~2.5 ms on each hook call
    from . import __version__
    global _UNREACHED
    _UNREACHED = None
    st = read_state(str(home))
    if st is None:
        return None
    windows = sys.platform == "win32" and not st["unix"]
    if windows and not _alive(st["pid"]):
        _UNREACHED = st  # a connection to a port nobody listens on takes Windows about two seconds to give up
        return None
    nonce = os.urandom(16).hex()
    env = "\0".join(f"{k}={v}" for k, v in os.environ.items() if k.startswith(ENV_PREFIXES) and "\0" not in v)
    fields = [__version__.encode(), op.encode(), nonce.encode(), "\0".join(argv).encode("utf-8"), os.getcwd().encode("utf-8"),
              env.encode("utf-8"), stdin]
    body = frame(fields)
    msg = MAGIC_Q + body + frame([hmac256(st["token"], body).encode()])
    try:
        try:
            if st["unix"]:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(0.5)
                s.connect(st["addr"])
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                if windows:
                    # 0.79.0: a connect() with a timeout made one answer in ten wait for a tick of the Windows clock
                    # (~15 ms); the process was seen running above, and the time limit is the system's own below
                    s.connect(("127.0.0.1", int(st["addr"])))
                else:
                    s.settimeout(0.5)
                    s.connect(("127.0.0.1", int(st["addr"])))
        except OSError:
            _UNREACHED = st
            raise
        try:
            if windows:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, int(timeout * 1000))
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, int(timeout * 1000))
            else:
                s.settimeout(timeout)
            s.sendall(msg)
            s.shutdown(socket.SHUT_WR)
            data = _recv_all(s)
        finally:
            s.close()
        if not data.startswith(MAGIC_A):
            return None
        code, out, err, given = unframe(data[len(MAGIC_A):], 4)
    except (OSError, ValueError):
        return None
    answer = frame([code, out, err])
    if not _same(given.decode("ascii", "replace"), hmac256(st["token"], nonce.encode() + answer)):
        return None
    try:
        c = int(code)
    except ValueError:
        return None
    if c == NOT_HANDLED:
        return None
    return {"code": c, "out": out.decode("utf-8"), "err": err.decode("utf-8")}


def start(home) -> None:
    """Start the daemon in the background, detached from the caller."""
    import subprocess
    if getattr(sys, "frozen", False):
        cmd = [sys.executable]
    else:
        # 0.79.0: the code the hook itself runs, from the folder it runs from, with Python told to read no PYTHONPATH,
        # user site or .pth file (as `verfy setup` writes the hook since 0.78.0)
        folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cmd = [sys.executable, "-I", "-S", "-c", f"import sys;sys.path.insert(0,{folder!r});from verfy.entry import main;sys.exit(main())"]
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
    if sys.platform == "win32":
        # 0.79.0: a hidden console of its own (NO_WINDOW) in a new process group, not DETACHED_PROCESS: a detached
        # Python was ended a few seconds after the hook that started it returned, so the daemon never stayed up
        kw["creationflags"] = 0x00000200 | 0x08000000  # NEW_PROCESS_GROUP | NO_WINDOW
        try:
            # 0.79.0: out of the agent's job object too, which may end every process in it when the hook returns;
            # a job that does not allow that refuses, and the daemon starts inside it as before
            subprocess.Popen([*cmd, "hookd", "run"], **{**kw, "creationflags": kw["creationflags"] | 0x01000000})  # noqa: S603
            return
        except OSError:
            pass
    else:
        kw["start_new_session"] = True
    subprocess.Popen([*cmd, "hookd", "run"], **kw)  # noqa: S603 - this Verfy


def hook(argv: list[str]) -> int | None:
    """``verfy hook EVENT`` through the daemon; None to answer it here (the input is left for that)."""
    from .sysroot import locked_folder
    if locked_folder() is not None:
        return None  # 0.76.0: under an administrator's lock the hook answers itself; the daemon's folder is VERFY_HOME's
    home = _home()
    if not os.path.exists(os.path.join(home, ENABLED)):
        return None
    buf = getattr(sys.stdin, "buffer", None)
    data = buf.read(MAX + 1) if buf is not None else sys.stdin.read().encode("utf-8")
    ans = call(home, argv, data)
    if ans is None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8")
        try:
            if _UNREACHED is not None:
                _forget(home, _UNREACHED)
            if read_state(home) is None:
                start(home)  # for the next call; this one is answered here
        except OSError:
            pass
        return None
    sys.stdout.write(ans["out"])
    sys.stdout.flush()
    if ans["err"]:
        sys.stderr.write(ans["err"])
        sys.stderr.flush()
    return ans["code"]


# ---------------------------------------------------------------- the client without Python (0.83.0)

NATIVE = "verfy-hook.exe" if sys.platform == "win32" else "verfy-hook"
PROTOCOL = "VFYQ1"


def native_path(home) -> str:
    """Where `verfy hookd native` keeps the client without Python: in Verfy's own folder, which the rules guard."""
    return os.path.join(str(home), "bin", NATIVE)


def native_version(path: str) -> str | None:
    """`verfy-hook --version` when it speaks this daemon's protocol, else None."""
    import subprocess
    try:
        p = subprocess.run([path, "--version"], capture_output=True, text=True, errors="replace", timeout=10)  # noqa: S603 - the file the person named
    except (OSError, subprocess.SubprocessError):
        return None
    out = p.stdout.strip()
    return out if p.returncode == 0 and out.startswith("verfy-hook ") and f"protocol {PROTOCOL}" in out else None


# 0.85.0: the same client is in the package for each system it is built for (native/, built and tested by the release
# itself), and `verfy setup --write` puts it in Verfy's folder, so a hook call takes a few milliseconds and not Python's
# start. Nothing else is downloaded, and wherever it cannot run the hook stays the Python one.
OFF = "hookd.off"                  # the person said no to the daemon: `verfy hookd disable`
NATIVE_OFF = "hookd.native-off"    # ... or to the client: `verfy hookd native-off`
OWN = "hookd.native-own"           # the SHA-256 of a client the person put in with `verfy hookd native PATH`


def packaged() -> str | None:
    """The client this package carries for this system, or None."""
    import platform
    cpu = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    name = {"linux": f"linux-{cpu}", "darwin": "macos", "win32": f"windows-{cpu}.exe"}.get(sys.platform)
    if cpu is None or name is None:
        return None
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "native", "verfy-hook-" + name)
    return path if os.path.isfile(path) else None


def unsigned_blocked() -> bool:
    """Windows' Smart App Control, on or still deciding, blocks programs no one signed, and the client is not signed:
    there the hook stays Python, and nothing is tried (Windows would show the person a warning)."""
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\CI\Policy") as k:
            return winreg.QueryValueEx(k, "VerifiedAndReputablePolicyState")[0] in (1, 2)
    except OSError:
        return False


def why_python(home) -> str | None:
    """Why the hook does not use the packaged client here, in words; None when it can."""
    from .sysroot import locked_folder
    home = str(home)
    if os.environ.get("VERFY_HOOKD") == "off" or os.path.exists(os.path.join(home, OFF)):
        return "the hook daemon is switched off"
    if os.path.exists(os.path.join(home, NATIVE_OFF)):
        return "switched off with `verfy hookd native-off`"
    if locked_folder() is not None:
        return "an administrator locked Verfy here, and then the hook answers itself"
    if packaged() is None:
        return "this package has no client for this system"
    if unsigned_blocked():
        return "Windows' Smart App Control blocks programs that are not signed"
    return None


def _digest(path: str) -> str:
    with open(path, "rb") as f:
        return _sha256()(f.read()).hexdigest()


def put(src: str, dest: str) -> str | None:
    """Copy ``src`` to ``dest`` in one step, once it has answered from there; its version, or None (nothing changed)."""
    import shutil
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".new"
    try:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, 0o755)
        version = native_version(tmp)
        if version is not None:
            os.replace(tmp, dest)
        return version
    except OSError:
        return None
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def adopt(home) -> str | None:
    """`verfy setup --write`: the packaged client in Verfy's folder (put there, or updated, when it is not), and its
    path; None when the hook is to stay Python."""
    home = str(home)
    if why_python(home) is not None:
        return native_prefix(home)
    src, dest = packaged(), native_path(home)
    try:
        if os.path.isfile(dest):
            if _digest(dest) in (_own(home), _digest(src)) and native_version(dest):
                return dest
        if put(src, dest) is None:
            return dest if os.path.isfile(dest) and native_version(dest) else None
        return dest
    except OSError:
        return None


def _own(home: str) -> str:
    try:
        with open(os.path.join(home, OWN), encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def native_state(home) -> str:
    """One line on which client the hook uses, for `verfy hookd status` and `verfy doctor`."""
    home = str(home)
    dest = native_path(home)
    if os.path.isfile(dest) and os.path.exists(os.path.join(home, ENABLED)) and os.environ.get("VERFY_HOOKD") != "off":
        try:
            have, src = _digest(dest), packaged()
            known = (_own(home), _digest(src)) if src else None
        except OSError:
            return "cannot be read: " + dest
        if known and have not in known:
            return "not the one in this package: run `verfy setup --write` yourself to put it back"
        return "without Python (verfy-hook)"
    return "Python: " + (why_python(home) or "`verfy setup --write` puts in the faster one")


def native_prefix(home=None) -> str | None:
    """The client without Python, when it is installed and the daemon is on; setup then writes each hook command as
    `<it> --verfy-version V --fallback <the Python hook command>`."""
    home = str(home or _home())
    path = native_path(home)
    if os.environ.get("VERFY_HOOKD") == "off" or not os.path.exists(os.path.join(home, ENABLED)) or not os.path.isfile(path):
        return None
    return path


def status(home) -> dict:
    st = read_state(str(home))
    alive = st is not None and call(str(home), ["ping"], b"", op="ping", timeout=3) is not None
    return {"enabled": os.path.exists(os.path.join(str(home), ENABLED)), "running": alive,
            "pid": st["pid"] if st else None, "version": st["version"] if st else None,
            "native": os.path.isfile(native_path(home))}
