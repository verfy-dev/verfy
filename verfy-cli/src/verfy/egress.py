"""``verfy run --proxy`` and ``verfy egress``: the network a command reaches, checked whatever program makes the request.

The hook sees the calls an agent makes through its tools. A script the agent runs, a package's install step or a
program it starts opens connections of its own, which no hook sees. This runs an HTTP proxy on 127.0.0.1 and starts
the command with ``HTTPS_PROXY`` and ``HTTP_PROXY`` pointing at it, so each connection a program makes through it is
checked with the policy's network rules (the deny list, ``network.allow`` with ``network.unknown``, private and
metadata addresses, AI providers, a mission's hosts) before it is opened. The first connection to each host and every
refused one (up to 20 a host) are recorded as receipts. HTTPS goes through as a tunnel (CONNECT): the proxy sees the
host and the port, never the content, so a path or a key inside an HTTPS request is not checked here.

The name is checked, then the address it resolves to: a name from outside that points at a private address, this
computer or the metadata address is refused unless the name is on ``network.allow``. The connection then goes to that
address, so a second DNS answer cannot change where it goes.

A program can ignore the proxy settings and connect directly. On Linux with Landlock network rules (kernel 6.7 or
later), ``verfy run --landlock --proxy`` closes that: the kernel lets the command and everything it starts open TCP
connections only to the proxy's port and the ports given with ``--allow-port``, so a direct connection fails. Landlock
knows ports, not addresses (an allowed port is allowed to every host), and it does not hold UDP, so DNS and QUIC are
not covered. Elsewhere the proxy covers the programs that honour the proxy settings (curl, git over HTTPS, pip, npm,
Python, Go and Rust HTTP clients, Node with NODE_USE_ENV_PROXY), and a program that does not is not held.
"""

from __future__ import annotations

import ipaddress
import os
import re
import selectors
import socket
import socketserver
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from ._util import host_match

HEADER_LIMIT = 64 * 1024
IDLE_SECONDS = 300
REFUSED_RECEIPTS = 20  # a host, so a program that retries in a loop does not fill the ledger
TARGET = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?|([A-Za-z0-9._-]+)(?::(\d{1,5}))?")
HOP_HEADERS = ("connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer", "upgrade")


def split_target(target: str, default_port: int) -> tuple[str, int] | None:
    """``host:port`` or ``[v6]:port`` from a CONNECT line; None when it is not one."""
    m = TARGET.fullmatch(target.strip())
    if not m:
        return None
    host = (m.group(1) or m.group(3) or "").lower().rstrip(".")
    port = int(m.group(2) or m.group(4) or default_port)
    if not host or not 0 < port < 65536:
        return None
    return host, port


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def inside_address(address: str) -> bool:
    """A private address, this computer, link-local (the metadata address), or another address that is not on the
    internet."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


def _finding(rule: str, verdict: str, message: str) -> dict:
    return {"rule": rule, "verdict": verdict, "message": message}


class Gate:
    """The decisions the proxy makes, and what it saw, for the receipts and the summary."""

    def __init__(self, policy: dict, record: Callable[..., Any] | None = None, agent: str = "proxy", on_ask: str = "deny",
                 resolve: Callable[..., list] | None = None):
        if on_ask not in ("deny", "allow"):
            raise ValueError("on_ask is deny or allow: nobody is there to answer a question from the proxy")
        self.policy, self.record, self.agent, self.on_ask = policy, record, agent, on_ask
        self.resolve = resolve or socket.getaddrinfo
        self.session = "ses_proxy_" + uuid.uuid4().hex[:12]
        self.lock = threading.Lock()
        self.record_lock = threading.Lock()
        self.hosts: dict[str, dict] = {}

    def _passes(self, decision: dict) -> bool:
        return decision["verdict"] == "allow" or (decision["verdict"] == "ask" and self.on_ask == "allow")

    def check(self, host: str, port: int, url: str | None = None, method: str | None = None) -> tuple[dict, dict]:
        """The policy's verdict on a connection to ``host:port`` (an HTTPS tunnel, or a plain HTTP ``url``)."""
        from .precheck import check
        args: dict[str, Any] = {"url": url or f"https://{_bracket(host)}:{port}/"}
        if method:
            args["method"] = method
        action = {"server": "verfy-proxy", "tool": "fetch", "arguments": args}
        return action, check(action, self.policy, {"agent": self.agent})

    def address(self, host: str, port: int) -> tuple[str | None, dict | None]:
        """Where to connect: the first address ``host`` resolves to, and a refusal when a name from outside points
        inside (a private address, this computer, the metadata address). (None, None) when it does not resolve."""
        if _is_ip(host):
            return host, None
        try:
            infos = self.resolve(host, port, 0, socket.SOCK_STREAM)
            address = str(infos[0][4][0])
        except (OSError, IndexError, UnicodeError):
            return None, None
        local_name = host == "localhost" or host.endswith(".localhost")
        allowed = any(host_match(p, host) for p in (self.policy.get("network") or {}).get("allow") or [])
        if inside_address(address) and not local_name and not allowed:
            return address, _finding("VFY-NET-004", "deny", f"`{host}` resolves to {address}, an address on a private network or this computer; a name is let through to one only when it is on network.allow.")
        return address, None

    def note(self, host: str, port: int, action: dict, decision: dict, allowed: bool) -> None:
        key = f"{_bracket(host)}:{port}"
        with self.lock:
            e = self.hosts.setdefault(key, {"host": host, "port": port, "allowed": 0, "refused": 0, "rules": set(), "sent": 0, "received": 0})
            first = e["allowed"] + e["refused"] == 0
            e["allowed" if allowed else "refused"] += 1
            e["rules"].update(f["rule"] for f in decision.get("findings") or [])
            write = self.record is not None and (first or (not allowed and e["refused"] <= REFUSED_RECEIPTS))
        if write:
            try:
                with self.record_lock:
                    self.record(action=action, decision=decision, session=self.session,
                                outcome={"status": "pending" if allowed else "blocked", "result_sha256": None})
            except Exception:  # noqa: BLE001 - a receipt that cannot be written does not open or close a connection
                pass

    def counted(self, host: str, port: int, sent: int, received: int) -> None:
        with self.lock:
            e = self.hosts.get(f"{_bracket(host)}:{port}")
            if e:
                e["sent"] += sent
                e["received"] += received

    def summary(self) -> list[str]:
        with self.lock:
            rows = sorted(self.hosts.values(), key=lambda e: (-e["refused"], -e["allowed"], e["host"]))
        if not rows:
            return ["verfy egress: no connections went through the proxy."]
        refused = sum(1 for e in rows if e["refused"])
        out = [f"verfy egress: {sum(e['allowed'] + e['refused'] for e in rows)} connections to {len(rows)} hosts"
               + (f"; {refused} host{'s' if refused != 1 else ''} refused" if refused else "")]
        for e in rows[:30]:
            what = f"refused {e['refused']}x" if e["refused"] else f"allowed {e['allowed']}x"
            rules = f" ({', '.join(sorted(e['rules']))})" if e["rules"] else ""
            out.append(f"  {what:<14} {_bracket(e['host'])}:{e['port']}{rules}")
        if len(rows) > 30:
            out.append(f"  ... and {len(rows) - 30} more")
        return out


def _read_head(conn: socket.socket) -> tuple[bytes, bytes] | None:
    """The request line and headers, and whatever came after them in the same reads."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > HEADER_LIMIT:
            return None
        chunk = conn.recv(8192)
        if not chunk:
            return None
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _send(conn: socket.socket, status: int, reason: str, text: str, rule: str | None = None) -> None:
    body = (text + "\n").encode("utf-8", "replace")
    extra = f"X-Verfy-Rule: {rule}\r\n" if rule else ""
    try:
        conn.sendall(f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
                     f"{extra}Connection: close\r\n\r\n".encode("latin-1") + body)
    except OSError:
        pass


def _origin_request(method: str, url: Any, version: str, header_lines: list[str]) -> bytes:
    """A plain HTTP request as the origin server expects it: the path only, no proxy headers, one request."""
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    keep = [h for h in header_lines if h and h.split(":", 1)[0].strip().lower() not in HOP_HEADERS]
    return (f"{method} {path} {version}\r\n" + "".join(h + "\r\n" for h in keep) + "Connection: close\r\n\r\n").encode("latin-1")


def _pipe(a: socket.socket, b: socket.socket) -> tuple[int, int]:
    """Copy both ways until both sides are done, or nothing moves for IDLE_SECONDS; bytes from ``a`` and from ``b``."""
    sel = selectors.DefaultSelector()
    counts = {a.fileno(): 0, b.fileno(): 0}
    sel.register(a, selectors.EVENT_READ, b)
    sel.register(b, selectors.EVENT_READ, a)
    open_ = 2
    try:
        while open_:
            events = sel.select(IDLE_SECONDS)
            if not events:
                break
            for key, _ in events:
                src, dst = key.fileobj, key.data
                try:
                    data = src.recv(65536)  # type: ignore[union-attr]
                except OSError:
                    return counts[a.fileno()], counts[b.fileno()]
                if not data:
                    sel.unregister(src)
                    open_ -= 1
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    dst.sendall(data)
                except OSError:
                    return counts[a.fileno()], counts[b.fileno()]
                counts[src.fileno()] += len(data)  # type: ignore[union-attr]
    finally:
        sel.close()
    return counts[a.fileno()], counts[b.fileno()]


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # noqa: C901 - one request, read, judged and passed on
        gate: Gate = self.server.gate  # type: ignore[attr-defined]
        conn: socket.socket = self.request
        conn.settimeout(30)
        try:
            got = _read_head(conn)
        except OSError:
            return
        if got is None:
            return _send(conn, 400, "Bad Request", "verfy egress: the request headers did not arrive whole.")
        head, rest = got
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            return _send(conn, 400, "Bad Request", "verfy egress: not an HTTP request.")
        method, target, version = parts[0].upper(), parts[1], parts[2]
        url = None
        if method == "CONNECT":
            hp = split_target(target, 443)
            if not hp:
                return _send(conn, 400, "Bad Request", f"verfy egress: `{target[:200]}` is not host:port.")
            host, port = hp
        else:
            try:
                url = urlsplit(target)
                port = url.port or 80
            except ValueError:
                return _send(conn, 400, "Bad Request", "verfy egress: the address has a port that is not a number.")
            if url.scheme.lower() != "http" or not url.hostname:
                return _send(conn, 400, "Bad Request", "verfy egress: only http:// addresses and CONNECT (for https) go through this proxy.")
            host = url.hostname.lower().rstrip(".")
        action, decision = gate.check(host, port, target if url else None, method if url else None)
        allowed = gate._passes(decision)
        address = None
        if allowed:
            address, inside = gate.address(host, port)
            if inside:
                decision = {**decision, "verdict": "deny", "findings": [*decision.get("findings", []), inside]}
                allowed = False
            elif address is None:
                return _send(conn, 502, "Bad Gateway", f"verfy egress: `{host}` could not be resolved.")
        gate.note(host, port, action, decision, allowed)
        if not allowed:
            refusals = [f for f in decision.get("findings", []) if f.get("verdict") != "allow"] or decision.get("findings", [])
            why = "; ".join(f"[{f['rule']}] {f['message']}" for f in refusals) or "the policy does not allow it"
            asked = decision["verdict"] == "ask"
            return _send(conn, 403, "Forbidden", f"Verfy blocked a connection to {_bracket(host)}:{port}: {why}"
                         + (" A person would have to approve it, and nobody can from here (verfy run --proxy --on-ask)." if asked else ""),
                         refusals[0]["rule"] if refusals else None)
        try:
            upstream = socket.create_connection((address, port), timeout=30)
        except OSError as e:
            return _send(conn, 502, "Bad Gateway", f"verfy egress: could not connect to {_bracket(host)}:{port} ({e.strerror or e}).")
        try:
            if url is None:
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                first = rest
            else:
                first = _origin_request(method, url, version, lines[1:]) + rest
            if first:
                upstream.sendall(first)
            conn.settimeout(60)
            upstream.settimeout(60)
            sent, received = _pipe(conn, upstream)
            gate.counted(host, port, sent + len(first), received)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows it would let another program take the same port
    request_queue_size = 128


def serve(gate: Gate, port: int = 0, host: str = "127.0.0.1") -> _Server:
    """Start the proxy in a thread of this process; ``server.server_address[1]`` is its port."""
    server = _Server((host, port), _Handler)
    server.gate = gate  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, name="verfy-proxy", daemon=True).start()
    return server


def proxy_env(env: dict, port: int) -> dict:
    """The environment for a command whose connections go through the proxy."""
    url = f"http://127.0.0.1:{port}"
    out = dict(env)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        out[k] = url
    out["NO_PROXY"] = out["no_proxy"] = "localhost,127.0.0.1,::1"
    out["NODE_USE_ENV_PROXY"] = "1"  # Node 24 and later send fetch and http through the variables with this
    out["PLAYWRIGHT_MCP_PROXY_SERVER"] = url  # 0.62.0: the browser a Playwright MCP server starts goes through the proxy too
    out["VERFY_PROXY"] = url
    return out


def run_command(command: list[str], policy: dict, *, kernel: bool = False, allow_write: Iterable[str] = (),
                allow_ports: Iterable[int] = (), on_ask: str = "deny", record: Callable[..., Any] | None = None,
                agent: str | None = None, port: int = 0, out: Any = None, windows: bool = False, state: Path | None = None,
                watch: bool = False, macos: bool = False, exec_allow: list[str] | None = None, appcontainer: bool = False) -> int:
    """Run ``command`` with its connections through the proxy (and, with ``kernel``, held there by Landlock, with UDP
    and raw sockets closed by seccomp); its exit code. With ``windows`` it runs in winsandbox.py's sandbox, where the
    network is not held. A summary of the hosts goes to ``out`` (stderr) when it ends."""
    from . import landlock
    out = out or sys.stderr
    if kernel:
        version = landlock.abi()
        if version < 1:
            raise landlock.LandlockError("this kernel has no Landlock, so the command was not run")
        if version < landlock.NET_ABI:
            raise landlock.LandlockError(f"this kernel's Landlock (ABI {version}) cannot hold network connections; that needs ABI {landlock.NET_ABI} "
                                         "(Linux 6.7 or later), so the command was not run. Without --landlock the proxy still checks "
                                         "the programs that use it.")
    gate = Gate(policy, record=record, agent=agent or f"proxy:{Path(command[0]).name}", on_ask=on_ask)
    server = serve(gate, port)
    bound = server.server_address[1]
    env = proxy_env(dict(os.environ), bound)
    print(f"verfy egress: on 127.0.0.1:{bound}" + (" (the kernel lets the command connect only there)" if macos else "")
          + (" (the kernel lets the command connect only there"
          + (f" and to ports {', '.join(str(p) for p in allow_ports)}" if allow_ports else "") + ", over TCP)" if kernel else ""), file=out)
    try:
        if watch:  # every program the command starts checked too (watch.py), inside Landlock when asked
            from . import watch as watcher
            confine, close = landlock.prepare(Path.cwd(), allow_write, [bound, *allow_ports], False) if kernel else (None, None)
            try:
                code = watcher.run(command, policy, on_ask=on_ask, record=record, agent=agent or f"watch:{Path(command[0]).name}", env=env,
                                   out=out, preexec=confine)
            finally:
                if close:
                    close()
        elif kernel:
            code = landlock.run(command, Path.cwd(), allow_write, env=env, connect_ports=[bound, *allow_ports], datagrams=False)
        elif appcontainer:  # 0.65.0: Windows' firewall lets the container connect only to the proxy (appctl.network_setup)
            from . import appcontainer as ac
            from .appctl import NET_NAME
            code = ac.run(command, Path.cwd(), state or Path.home() / ".verfy", allow_write, env=env, network=True, out=out,
                          keep_profile=True, name=NET_NAME, proxied=True)
        elif windows:
            from . import winsandbox
            code = winsandbox.run(command, Path.cwd(), state or Path.home() / ".verfy", allow_write, env=env, policy=policy, out=out)
        elif macos:  # 0.62.0: Seatbelt lets the command connect only to the proxy, so each connection is checked before it is made
            from . import seatbelt
            code = seatbelt.run(command, str(Path.cwd()), list(allow_write), exec_allow, env=env, proxy_port=bound)
        else:
            code = subprocess.call(command, env=env)
    finally:
        server.shutdown()
        server.server_close()
    for line in gate.summary():
        print(line, file=out)
    return code
