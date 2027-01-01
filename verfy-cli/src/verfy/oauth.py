"""Signing in to a remote MCP server with OAuth, so the gateway can guard it too (0.72.0): ``verfy oauth``.

Until now a remote server that signs in with OAuth (GitHub's, Linear's, Notion's, Sentry's, Atlassian's) was left out
of the gateway: the bridge could send a fixed key, not sign in. This does what the MCP authorization spec asks of a
client, with no dependency:

1. the server's protected resource metadata (RFC 9728), from its ``WWW-Authenticate`` answer or the well-known path;
2. its authorization server's metadata (RFC 8414, or OpenID Connect discovery);
3. a client registered on the fly (RFC 7591) when the server allows it, or ``--client-id`` when it does not;
4. the authorization code flow with PKCE (S256) and the ``resource`` parameter (RFC 8707), in the person's own browser,
   answered on a loopback address only this computer can reach (RFC 8252); the ``state`` is checked;
5. the token kept for this user only: on Windows in ``~/.verfy/oauth`` encrypted with DPAPI; on macOS in the Keychain and
   on Linux in the Secret Service (GNOME Keyring, KWallet) when one answers (0.86.0), with only the server's address in
   ``~/.verfy/oauth``; without one, in a file there only its owner can read (0600). It is refreshed when it runs out, and never put on a command line or in a config.

``verfy oauth login URL`` signs in once; ``verfy proxy --url URL --oauth`` (``verfy setup --write`` adds it for a
server signed in to) then sends the token on every request and refreshes it. Only https endpoints are used, except a
server on this computer.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

LOCAL = {"localhost", "127.0.0.1", "::1"}
LOGIN_TIMEOUT = 300.0


class OAuthError(RuntimeError):
    pass


def _key(url: str) -> str:
    return hashlib.sha256(url.rstrip("/").encode("utf-8")).hexdigest()[:24]


def _dir(home: Path) -> Path:
    return home / "oauth"


def _check_url(url: str, what: str) -> str:
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https" or (u.scheme == "http" and (u.hostname or "") in LOCAL):
        return url
    raise OAuthError(f"the {what} ({url}) is not an https:// address; a token is never sent over plain http")


# ---------------------------------------------------------------- the token at rest

def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    src, dst = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), Blob()
    crypt = ctypes.windll.crypt32
    fn = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    entropy = b"verfy-oauth"
    ebuf = ctypes.create_string_buffer(entropy, len(entropy))
    ent = Blob(len(entropy), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    if not fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(dst)):  # CRYPTPROTECT_UI_FORBIDDEN
        raise OAuthError("Windows could not " + ("protect" if protect else "read") + " the stored token (DPAPI)")
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(dst.pbData)


SERVICE = "verfy-oauth"
PART = 2000  # `security -i` reads lines of at most 4096 characters
KEYRING_TIMEOUT = 8.0  # a locked keyring asks in a window; a hook or a server on its own has nobody to answer


def _run(argv: list[str], text: str = "") -> tuple[int, str]:
    import subprocess
    try:
        p = subprocess.run(argv, input=text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=KEYRING_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return p.returncode, p.stdout


def _keyring(home: Path) -> str | None:
    """'keychain' (macOS) or 'secret-service' (Linux) when this is the account's own Verfy folder and the system's own
    program for it is there; a folder elsewhere (a container, a test) keeps its tokens beside it."""
    if sys.platform == "win32":
        return None
    try:
        import pwd
        own = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".verfy"
        if os.path.realpath(home) != os.path.realpath(own):
            return None
    except (ImportError, KeyError, OSError):
        return None
    if sys.platform == "darwin":
        return "keychain" if os.access("/usr/bin/security", os.X_OK) else None
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS") and os.access("/usr/bin/secret-tool", os.X_OK):
        return "secret-service"
    return None


def _keyring_put(kind: str, key: str, raw: bytes) -> int | None:
    """Put ``raw`` in the system's store, never on a command line; the number of parts, or None when it did not take it."""
    text = base64.b64encode(raw).decode("ascii")
    parts = [text[i:i + PART] for i in range(0, len(text), PART)]
    for i, part in enumerate(parts):
        if kind == "keychain":
            code, _ = _run(["/usr/bin/security", "-i"], f"add-generic-password -U -a {key}.{i} -s {SERVICE} -w {part}\n")
        else:
            code, _ = _run(["/usr/bin/secret-tool", "store", f"--label=Verfy: sign-in to an MCP server ({i + 1} of {len(parts)})",
                            "service", SERVICE, "account", f"{key}.{i}"], part)
        if code:
            return None
    return len(parts) if _keyring_get(kind, key, len(parts)) == raw else None


def _keyring_get(kind: str, key: str, parts: int) -> bytes | None:
    out = []
    for i in range(min(parts, 64)):
        if kind == "keychain":
            code, text = _run(["/usr/bin/security", "find-generic-password", "-a", f"{key}.{i}", "-s", SERVICE, "-w"])
        else:
            code, text = _run(["/usr/bin/secret-tool", "lookup", "service", SERVICE, "account", f"{key}.{i}"])
        if code or not text.strip():
            return None
        out.append(text.strip())
    try:
        return base64.b64decode("".join(out), validate=True)
    except ValueError:
        return None


def _keyring_drop(kind: str, key: str, parts: int, start: int = 0) -> None:
    for i in range(start, min(parts, 64)):
        if kind == "keychain":
            _run(["/usr/bin/security", "delete-generic-password", "-a", f"{key}.{i}", "-s", SERVICE])
        else:
            _run(["/usr/bin/secret-tool", "clear", "service", SERVICE, "account", f"{key}.{i}"])


def _kept(path: Path) -> dict:
    """What the file of a server holds now: {} when there is none."""
    try:
        body = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return body if isinstance(body, dict) else {}


def save(home: Path, record: dict) -> Path:
    from .fileio import atomic_write
    raw = json.dumps(record).encode("utf-8")
    key = _key(record["url"])
    kind = _keyring(home)
    had = _kept(_dir(home) / f"{key}.json")
    parts = _keyring_put(kind, key, raw) if kind else None
    if sys.platform == "win32":
        body: dict = {"v": 1, "dpapi": base64.b64encode(_dpapi(raw, True)).decode("ascii")}
    elif kind and parts:
        body = {"v": 2, "keyring": kind, "key": key, "parts": parts, "url": record["url"]}
    else:
        body = {"v": 1, "plain": record}
    if had.get("keyring") and isinstance(had.get("parts"), int):  # a longer or older one leaves nothing behind
        _keyring_drop(had["keyring"], key, had["parts"], parts or 0)
    path = _dir(home) / f"{_key(record['url'])}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    atomic_write(path, json.dumps(body), mode=0o600)
    return path


def _decode(body: dict) -> dict | None:
    if "dpapi" in body:
        if sys.platform != "win32":
            return None
        rec = json.loads(_dpapi(base64.b64decode(body["dpapi"]), False).decode("utf-8"))
    elif body.get("keyring") in ("keychain", "secret-service"):
        key, parts = body.get("key"), body.get("parts")
        if not (isinstance(key, str) and key.isalnum() and isinstance(parts, int)):
            return None
        raw = _keyring_get(body["keyring"], key, parts)
        rec = json.loads(raw.decode("utf-8")) if raw else None
    else:
        rec = body.get("plain")
    return rec if isinstance(rec, dict) else None


def load(home: Path, url: str) -> dict | None:
    try:
        return _decode(json.loads((_dir(home) / f"{_key(url)}.json").read_text("utf-8")))
    except (OSError, ValueError):
        return None


def logout(home: Path, url: str) -> bool:
    path = _dir(home) / f"{_key(url)}.json"
    if path.exists():
        had = _kept(path)
        if had.get("keyring") and isinstance(had.get("parts"), int):
            _keyring_drop(had["keyring"], _key(url), had["parts"])
        path.unlink()
        return True
    return False


def signed_in(home: Path) -> list[dict]:
    """The servers signed in to, without their tokens."""
    out = []
    d = _dir(home)
    for f in sorted(d.glob("*.json")) if d.is_dir() else []:
        try:
            rec = _decode(json.loads(f.read_text("utf-8")))
        except (OSError, ValueError, KeyError, OAuthError):
            continue
        if rec:
            out.append({"url": rec.get("url"), "issuer": rec.get("issuer"), "expires_at": rec.get("expires_at"),
                        "refresh": bool(rec.get("refresh_token")), "scope": rec.get("scope")})
    return out


# ---------------------------------------------------------------- HTTP

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def _request(url: str, *, data: dict | None = None, form: dict | None = None, method: str | None = None,
             opener=None, timeout: float = 20) -> tuple[int, dict, dict]:
    """(status, headers, JSON body or {}) without following redirects."""
    body = None
    headers = {"Accept": "application/json", "User-Agent": "verfy"}
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif form is not None:
        body = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, method=method or ("POST" if body is not None else "GET"), headers=headers)
    op = opener or urllib.request.build_opener(_NoRedirect)
    try:
        resp = op.open(req, timeout=timeout)
        status, hdrs, raw = resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        status, hdrs, raw = e.code, dict(e.headers or {}), e.read() if hasattr(e, "read") else b""
    except (urllib.error.URLError, OSError) as e:
        raise OAuthError(f"cannot reach {urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', None) or e}") from None
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        parsed = {}
    return status, {k.lower(): v for k, v in hdrs.items()}, parsed if isinstance(parsed, dict) else {}


def _resource_metadata_url(www_authenticate: str) -> str | None:
    import re
    m = re.search(r'resource_metadata\s*=\s*"([^"]+)"', www_authenticate or "")
    return m.group(1) if m else None


def discover(url: str, opener=None) -> dict:
    """The authorization server and scopes for an MCP server: what the server says (RFC 9728), then the server's
    metadata (RFC 8414 or OpenID Connect)."""
    _check_url(url, "server's address")
    u = urllib.parse.urlsplit(url)
    origin = f"{u.scheme}://{u.netloc}"
    status, hdrs, _ = _request(url, data={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verfy", "version": "oauth"}}}, opener=opener)
    candidates = []
    prm_url = _resource_metadata_url(hdrs.get("www-authenticate", ""))
    if prm_url:
        candidates.append(prm_url)
    path = u.path.rstrip("/")
    candidates += [f"{origin}/.well-known/oauth-protected-resource{path}", f"{origin}/.well-known/oauth-protected-resource"]
    prm: dict = {}
    for c in candidates:
        _check_url(c, "resource metadata")
        st, _, body = _request(c, opener=opener)
        if st == 200 and body:
            prm = body
            break
    issuers = [str(x) for x in prm.get("authorization_servers") or []] or [origin]  # the 2025-03-26 spec: the server's own origin
    issuer = _check_url(issuers[0].rstrip("/"), "authorization server")
    iu = urllib.parse.urlsplit(issuer)
    ipath = iu.path.rstrip("/")
    iorigin = f"{iu.scheme}://{iu.netloc}"
    meta: dict = {}
    for c in (f"{iorigin}/.well-known/oauth-authorization-server{ipath}", f"{iorigin}/.well-known/openid-configuration{ipath}",
              f"{issuer}/.well-known/openid-configuration"):
        st, _, body = _request(c, opener=opener)
        if st == 200 and body.get("authorization_endpoint") and body.get("token_endpoint"):
            meta = body
            break
    if not meta:
        if prm or status == 401:
            raise OAuthError(f"{issuer} publishes no OAuth metadata (RFC 8414 or OpenID Connect)")
        raise OAuthError(f"{url} did not ask to sign in (it answered {status}); give it a key with --bearer-env instead")
    if meta.get("issuer") and str(meta["issuer"]).rstrip("/") != issuer:
        raise OAuthError(f"the authorization server's metadata names another issuer ({meta['issuer']})")
    if "S256" not in (meta.get("code_challenge_methods_supported") or ["S256"]):
        raise OAuthError("the authorization server does not support PKCE with S256")
    for k in ("authorization_endpoint", "token_endpoint", "registration_endpoint"):
        if meta.get(k):
            _check_url(meta[k], k.replace("_", " "))
    return {"url": url.rstrip("/"), "issuer": issuer, "authorization_endpoint": meta["authorization_endpoint"],
            "token_endpoint": meta["token_endpoint"], "registration_endpoint": meta.get("registration_endpoint"),
            "scopes": [str(s) for s in prm.get("scopes_supported") or []], "resource": str(prm.get("resource") or url).rstrip("/")}


def register(info: dict, redirect: str, opener=None) -> dict:
    if not info.get("registration_endpoint"):
        raise OAuthError("this server does not register clients on the fly; register Verfy with it and give --client-id")
    st, _, body = _request(info["registration_endpoint"], data={
        "client_name": "Verfy", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "none"}, opener=opener)
    if st not in (200, 201) or not body.get("client_id"):
        raise OAuthError(f"registering with {info['issuer']} failed ({st}: {body.get('error_description') or body.get('error') or ''})")
    return {"client_id": body["client_id"], "client_secret": body.get("client_secret")}


def pkce() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


class _Catch(http.server.BaseHTTPRequestHandler):
    result: dict = {}

    def do_GET(self):  # noqa: N802
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if urllib.parse.urlsplit(self.path).path != "/callback":
            self.send_response(404)
            self.end_headers()
            return
        type(self).result = {k: v[0] for k, v in q.items()}
        ok = "code" in q
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(("<p>Verfy: " + ("signed in. You can close this tab." if ok else "sign-in did not finish.") + "</p>").encode("utf-8"))

    def log_message(self, *a):
        pass


def login(home: Path, url: str, *, client_id: str | None = None, scope: str | None = None,
          open_browser: Callable[[str], Any] | None = None, opener=None, timeout: float = LOGIN_TIMEOUT,
          say: Callable[[str], None] = print) -> dict:
    """Sign in to ``url`` in the person's browser and keep the token. Returns what was kept, without the tokens."""
    info = discover(url, opener)

    class Catch(_Catch):
        result: dict = {}
    srv = http.server.HTTPServer(("127.0.0.1", 0), Catch)
    redirect = f"http://127.0.0.1:{srv.server_port}/callback"
    # served from now on, so shutdown() below never waits for a loop that did not start
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    try:
        client = {"client_id": client_id, "client_secret": None} if client_id else register(info, redirect, opener)
        verifier, challenge = pkce()
        state = secrets.token_urlsafe(24)
        scopes = scope or " ".join(info["scopes"])
        q = {"response_type": "code", "client_id": client["client_id"], "redirect_uri": redirect, "code_challenge": challenge,
             "code_challenge_method": "S256", "state": state, "resource": info["resource"]}
        if scopes:
            q["scope"] = scopes
        auth = info["authorization_endpoint"] + ("&" if "?" in info["authorization_endpoint"] else "?") + urllib.parse.urlencode(q)
        say(f"Sign in to {info['issuer']} in your browser. If it does not open, open this address:\n  {auth}")
        if open_browser is None:
            import webbrowser
            open_browser = webbrowser.open
        open_browser(auth)
        end = time.monotonic() + timeout
        while not Catch.result and time.monotonic() < end:
            time.sleep(0.1)
    finally:
        srv.shutdown()
        srv.server_close()
    got = Catch.result
    if not got:
        raise OAuthError("no answer from the browser in time; run it again")
    if got.get("state") != state:
        raise OAuthError("the answer's state does not match the request's: refused (it may not come from this sign-in)")
    if "code" not in got:
        raise OAuthError(f"the sign-in was refused: {got.get('error_description') or got.get('error') or 'no code'}")
    form = {"grant_type": "authorization_code", "code": got["code"], "redirect_uri": redirect, "client_id": client["client_id"],
            "code_verifier": verifier, "resource": info["resource"]}
    if client.get("client_secret"):
        form["client_secret"] = client["client_secret"]
    st, _, tok = _request(info["token_endpoint"], form=form, opener=opener)
    if st != 200 or not tok.get("access_token"):
        raise OAuthError(f"the token exchange failed ({st}: {tok.get('error_description') or tok.get('error') or ''})")
    record = {**info, **client, "access_token": tok["access_token"], "refresh_token": tok.get("refresh_token"),
              "expires_at": time.time() + float(tok["expires_in"]) if tok.get("expires_in") else None,
              "scope": tok.get("scope") or scopes, "token_type": tok.get("token_type", "Bearer")}
    save(home, record)
    return {k: v for k, v in record.items() if k not in ("access_token", "refresh_token", "client_secret")}


def refresh(home: Path, rec: dict, opener=None) -> dict:
    if not rec.get("refresh_token"):
        raise OAuthError(f"the token for {rec['url']} ran out and cannot be refreshed: run verfy oauth login {rec['url']}")
    form = {"grant_type": "refresh_token", "refresh_token": rec["refresh_token"], "client_id": rec["client_id"], "resource": rec["resource"]}
    if rec.get("client_secret"):
        form["client_secret"] = rec["client_secret"]
    st, _, tok = _request(_check_url(rec["token_endpoint"], "token endpoint"), form=form, opener=opener)
    if st != 200 or not tok.get("access_token"):
        raise OAuthError(f"refreshing the token for {rec['url']} failed ({st}): run verfy oauth login {rec['url']}")
    rec = {**rec, "access_token": tok["access_token"], "refresh_token": tok.get("refresh_token") or rec["refresh_token"],
           "expires_at": time.time() + float(tok["expires_in"]) if tok.get("expires_in") else None}
    save(home, rec)
    return rec


def token(home: Path, url: str, *, force: bool = False, opener=None) -> str:
    """A valid access token for ``url``: the kept one, refreshed when it runs out within a minute (or ``force``)."""
    rec = load(home, url.rstrip("/"))
    if rec is None:
        raise OAuthError(f"not signed in to {url}: run verfy oauth login {url}")
    if force or (rec.get("expires_at") and float(rec["expires_at"]) - time.time() < 60):
        rec = refresh(home, rec, opener)
    return str(rec["access_token"])
