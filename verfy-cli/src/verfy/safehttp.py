"""HTTPS requests that carry a key (0.84.0): ``verfy outcome --auth-env`` and the payment clients in providers.py.

Python's urllib follows a redirect with the same headers, also to another host: a server that answers "302, go to
evil.example" receives the caller's API key. Here a request with a key goes to the host it was written for and nowhere
else: only https, no redirect to another host or port, and none at all for a request that changes something. The key is
read from an environment variable, never from the command line, and is taken out of every message.
"""

from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

TIMEOUT = 30
BODY_MAX = 16 * 1024 * 1024


class HTTPProblem(OSError):
    """No usable answer came back. The message never holds the key."""


def secret_from_env(name: str) -> str:
    """The key in the environment variable ``name``. No error message repeats the value, or the name when it looks like
    a key someone put in its place."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,99}", name):
        raise ValueError("give the NAME of an environment variable, in capitals, such as STRIPE_KEY; never the key itself")
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"the environment variable {name} is not set")
    if len(value) > 4096 or not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ValueError(f"the value of {name} is not a key (spaces, line breaks or other odd characters)")
    return value


def _origin(url: str) -> tuple[str, str, int]:
    u = urlsplit(url)
    return u.scheme.lower(), (u.hostname or "").lower(), u.port or (443 if u.scheme.lower() == "https" else 80)


def check_url(url: str) -> str:
    u = urlsplit(url)
    if u.scheme.lower() != "https" or not u.hostname:
        raise ValueError("a request with a key goes over https only")
    if u.username is not None or u.password is not None:
        raise ValueError("the URL must not contain a username or password")
    return url


class _SameOrigin(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D102
        if req.get_method() not in ("GET", "HEAD"):
            raise HTTPProblem(f"the server answered {code}, a redirect; a request that changes something is not sent anywhere else")
        if _origin(newurl) != _origin(req.full_url):
            raise HTTPProblem(f"the server redirects to another host ({urlsplit(newurl).hostname}); the key was not sent there")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request(method: str, url: str, *, headers: dict[str, str], body: bytes | None = None, secret: str = "", timeout: float = TIMEOUT,
            opener: Callable[..., Any] | None = None) -> tuple[int, dict[str, str], bytes]:
    """``(status, headers in lower case, body)``; HTTPProblem when no answer came."""
    check_url(url)
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "verfy-cli", **headers})
    try:
        with (opener or urllib.request.build_opener(_SameOrigin()).open)(req, timeout=timeout) as resp:
            raw = resp.read(BODY_MAX + 1)
            status, got = resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        try:
            raw, status, got = e.read(BODY_MAX + 1), e.code, {k.lower(): v for k, v in (e.headers or {}).items()}
        except OSError as err:
            raise HTTPProblem(f"the answer broke off ({type(err).__name__})") from None
    except HTTPProblem:
        raise
    except urllib.error.URLError as e:
        if isinstance(e.reason, HTTPProblem):
            raise e.reason from None
        raise HTTPProblem(hide(f"no answer: {e.reason}", secret)) from None
    except (OSError, ValueError) as e:  # ValueError: http.client names a bad header's value in its message
        raise HTTPProblem(hide(f"no answer: {type(e).__name__}: {e}", secret)) from None
    except Exception as e:  # noqa: BLE001 - http.client's own errors (a truncated or malformed answer)
        raise HTTPProblem(hide(f"no answer: {type(e).__name__}", secret)) from None
    if len(raw) > BODY_MAX:
        raise HTTPProblem("the answer is larger than 16 MB")
    return status, got, raw


def hide(text: str, secret: str) -> str:
    return text.replace(secret, "[key]") if secret else text
