"""Send the ledger to a SIEM or a SOAR: Splunk's HTTP Event Collector, or any webhook, signed (``verfy export``).

* ``splunk``: one HEC event per receipt (``{"time", "host", "source", "sourcetype": "verfy:receipt", "event": {...}}``),
  posted to ``/services/collector/event`` with ``Authorization: Splunk <token>`` (the token from an environment
  variable, never from the command line).
* ``webhook``: one JSON body with the receipts as OCSF events, signed with HMAC-SHA256 over the raw body in
  ``X-Verfy-Signature: sha256=<hex>`` with a time in ``X-Verfy-Timestamp`` (the signed text is ``<timestamp>.<body>``),
  so the receiver can check it came from whoever holds the secret and is not a replay. ``verify_webhook`` is the check.

Both carry what receipts hold: tool names, verdicts, rule ids and hashes, never arguments. A state file remembers the
last receipt sent to each destination, so a repeated run sends only what is new.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .export import ocsf
from .receipts import receipt_hash


def hec_events(receipts: list[dict], version: str, host: str) -> list[dict]:
    out = []
    for r, ev in zip(receipts, ocsf(receipts, version, host)):
        t = datetime.fromisoformat(str(r["issued_at"]).replace("Z", "+00:00")).timestamp()
        out.append({"time": round(t, 3), "host": host, "source": "verfy", "sourcetype": "verfy:receipt", "event": ev})
    return out


def sign_webhook(body: bytes, secret: bytes, timestamp: int | None = None) -> dict:
    ts = str(int(time.time()) if timestamp is None else timestamp)
    mac = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"X-Verfy-Timestamp": ts, "X-Verfy-Signature": "sha256=" + mac}


def verify_webhook(body: bytes, headers: dict, secret: bytes, tolerance: int = 300, now: int | None = None) -> bool:
    """For the receiver: the signature covers this body and this time, and the time is within ``tolerance`` seconds."""
    h = {k.lower(): v for k, v in headers.items()}
    ts, sig = h.get("x-verfy-timestamp", ""), h.get("x-verfy-signature", "")
    if not ts.isdigit() or not sig.startswith("sha256="):
        return False
    if abs((now if now is not None else int(time.time())) - int(ts)) > tolerance:
        return False
    want = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig[7:])


def _post(url: str, body: bytes, headers: dict, opener: Callable[..., Any] | None = None) -> int:
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "verfy-cli", **headers}, method="POST")
    try:
        with (opener or urllib.request.urlopen)(req, timeout=30) as resp:  # noqa: S310 - the endpoint the person named
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def new_since(receipts: list[dict], state: Path, dest: str) -> list[dict]:
    """The receipts after the last one sent to ``dest`` (by hash), or all of them."""
    try:
        last = json.loads(state.read_text("utf-8")).get(dest)
    except (OSError, ValueError, AttributeError):
        last = None
    if not last:
        return receipts
    for i, r in enumerate(receipts):
        if receipt_hash(r) == last:
            return receipts[i + 1:]
    return receipts  # the last one sent is not in this ledger any more: send all


def remember(receipts: list[dict], state: Path, dest: str) -> None:
    if not receipts:
        return
    try:
        data = json.loads(state.read_text("utf-8"))
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    data[dest] = receipt_hash(receipts[-1])
    from .fileio import atomic_write
    atomic_write(state, json.dumps(data, indent=2) + "\n")


def send_splunk(url: str, token: str, receipts: list[dict], version: str, host: str, opener: Callable[..., Any] | None = None, batch: int = 500) -> int:
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/services/collector/event"):
        endpoint += "/services/collector/event"
    events = hec_events(receipts, version, host)
    for i in range(0, len(events), batch):
        body = "\n".join(json.dumps(e, separators=(",", ":")) for e in events[i:i + batch]).encode("utf-8")
        status = _post(endpoint, body, {"Authorization": "Splunk " + token}, opener)
        if status >= 300:
            raise OSError(f"Splunk answered {status}")
    return len(events)


def send_webhook(url: str, secret: bytes, receipts: list[dict], version: str, host: str, opener: Callable[..., Any] | None = None, batch: int = 500) -> int:
    events = ocsf(receipts, version, host)
    for i in range(0, len(events), batch):
        body = json.dumps({"source": "verfy", "version": version, "host": host, "events": events[i:i + batch]}, separators=(",", ":")).encode("utf-8")
        status = _post(url, body, sign_webhook(body, secret), opener)
        if status >= 300:
            raise OSError(f"the webhook answered {status}")
    return len(events)
