"""Send the ledger to a SIEM or a SOAR: Splunk's HTTP Event Collector, Datadog, Elastic, Microsoft Sentinel, or any
webhook, signed (``verfy export``).

* ``splunk``: one HEC event per receipt (``{"time", "host", "source", "sourcetype": "verfy:receipt", "event": {...}}``),
  posted to ``/services/collector/event`` with ``Authorization: Splunk <token>`` (the token from an environment
  variable, never from the command line).
* ``webhook``: one JSON body with the receipts as OCSF events, signed with HMAC-SHA256 over the raw body in
  ``X-Verfy-Signature: sha256=<hex>`` with a time in ``X-Verfy-Timestamp`` (the signed text is ``<timestamp>.<body>``),
  so the receiver can check it came from whoever holds the secret and is not a replay. ``verify_webhook`` is the check.

* ``datadog`` (0.79.0): Datadog's Logs API v2 (``/api/v2/logs``, ``DD-API-KEY``), one log per receipt, source ``verfy``.
* ``elastic`` (0.79.0): an Elasticsearch or OpenSearch index through ``_bulk`` (``Authorization: ApiKey``), one
  document per receipt with ``@timestamp``; a bulk answer that reports errors counts as not sent.
* ``sentinel`` (0.79.0): Azure Monitor's Logs Ingestion API (a data collection rule's stream, the way Microsoft
  Sentinel takes custom logs), with a token for an Entra ID application (client credentials: VERFY_SENTINEL_TENANT,
  VERFY_SENTINEL_CLIENT_ID and the secret in VERFY_SENTINEL_SECRET).

All carry what receipts hold: tool names, verdicts, rule ids and hashes, never arguments. A state file remembers the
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


def _post(url: str, body: bytes, headers: dict, opener: Callable[..., Any] | None = None, want_body: bool = False):
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "verfy-cli", **headers}, method="POST")
    try:
        with (opener or urllib.request.urlopen)(req, timeout=30) as resp:  # noqa: S310 - the endpoint the person named
            return (resp.status, resp.read()) if want_body else resp.status
    except urllib.error.HTTPError as e:
        return (e.code, b"") if want_body else e.code


def _flat(r: dict, ev: dict, host: str) -> dict:
    """The fields a SIEM indexes, from one receipt and its OCSF event."""
    act, dec = r.get("action") or {}, r.get("decision") or {}
    return {"time": r.get("issued_at"), "receipt_id": r.get("id"), "seq": r.get("seq"), "agent": r.get("agent"), "session": r.get("session"),
            "server": act.get("server"), "tool": act.get("tool"), "kind": act.get("kind"), "verdict": dec.get("verdict"),
            "rules": dec.get("rules") or [], "status": (r.get("outcome") or {}).get("status"), "host": host, "ocsf": ev}


def send_datadog(url: str, api_key: str, receipts: list[dict], version: str, host: str, opener: Callable[..., Any] | None = None,
                 batch: int = 500) -> int:
    """Datadog's Logs API v2; ``url`` is the intake for the account's site (https://http-intake.logs.datadoghq.com,
    .eu, us3, us5, ap1...)."""
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/api/v2/logs"):
        endpoint += "/api/v2/logs"
    logs = [{"ddsource": "verfy", "service": "verfy", "hostname": host, "ddtags": f"source:verfy,verfy_version:{version}",
             "message": json.dumps(_flat(r, ev, host), separators=(",", ":"))}
            for r, ev in zip(receipts, ocsf(receipts, version, host))]
    for i in range(0, len(logs), batch):
        status = _post(endpoint, json.dumps(logs[i:i + batch], separators=(",", ":")).encode("utf-8"), {"DD-API-KEY": api_key}, opener)
        if status >= 300:
            raise OSError(f"Datadog answered {status}")
    return len(logs)


def send_elastic(url: str, api_key: str, receipts: list[dict], version: str, host: str, opener: Callable[..., Any] | None = None,
                 batch: int = 500) -> int:
    """``url`` is the index (https://my-cluster.es.example.com/verfy-receipts); documents go through its ``_bulk``."""
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/_bulk"):
        endpoint += "/_bulk"
    docs = []
    for r, ev in zip(receipts, ocsf(receipts, version, host)):
        doc = _flat(r, ev, host)
        doc["@timestamp"] = doc.pop("time")
        docs.append(doc)
    for i in range(0, len(docs), batch):
        lines = []
        for d in docs[i:i + batch]:
            lines += [json.dumps({"create" if endpoint.split("/")[-2].startswith(("logs-", ".ds-")) else "index": {"_id": d["receipt_id"]}}),
                      json.dumps(d, separators=(",", ":"))]
        status, raw = _post(endpoint, ("\n".join(lines) + "\n").encode("utf-8"),
                            {"Authorization": "ApiKey " + api_key, "Content-Type": "application/x-ndjson"}, opener, want_body=True)
        if status >= 300:
            raise OSError(f"Elastic answered {status}")
        try:
            if json.loads(raw or b"{}").get("errors"):
                raise OSError("Elastic took the request but reported errors for some documents")
        except ValueError:
            pass
    return len(docs)


def sentinel_token(tenant: str, client_id: str, secret: str, opener: Callable[..., Any] | None = None) -> str:
    """A token for Azure Monitor from Entra ID's client credentials flow."""
    import urllib.parse
    body = urllib.parse.urlencode({"client_id": client_id, "client_secret": secret, "grant_type": "client_credentials",
                                   "scope": "https://monitor.azure.com//.default"}).encode("ascii")
    url = f"https://login.microsoftonline.com/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0/token"
    status, raw = _post(url, body, {"Content-Type": "application/x-www-form-urlencoded"}, opener, want_body=True)
    if status >= 300:
        raise OSError(f"Entra ID answered {status} for the token")
    try:
        return json.loads(raw)["access_token"]
    except (ValueError, KeyError) as e:
        raise OSError("Entra ID gave no access token") from e


def send_sentinel(url: str, token: str, receipts: list[dict], version: str, host: str, opener: Callable[..., Any] | None = None,
                  batch: int = 500) -> int:
    """``url`` is a data collection rule's stream on its ingestion endpoint:
    https://<dce>.ingest.monitor.azure.com/dataCollectionRules/<dcr-immutable-id>/streams/Custom-VerfyReceipts_CL
    (the table's columns: TimeGenerated, ReceiptId, Agent, Session, Server, Tool, Kind, Verdict, Rules, Status, Computer,
    Event)."""
    endpoint = url if "api-version=" in url else url + ("&" if "?" in url else "?") + "api-version=2023-01-01"
    rows = []
    for r, ev in zip(receipts, ocsf(receipts, version, host)):
        f = _flat(r, ev, host)
        rows.append({"TimeGenerated": f["time"], "ReceiptId": f["receipt_id"], "Agent": f["agent"], "Session": f["session"],
                     "Server": f["server"], "Tool": f["tool"], "Kind": f["kind"], "Verdict": f["verdict"], "Rules": ",".join(f["rules"]),
                     "Status": f["status"], "Computer": host, "Event": ev})
    for i in range(0, len(rows), batch):
        status = _post(endpoint, json.dumps(rows[i:i + batch], separators=(",", ":")).encode("utf-8"), {"Authorization": "Bearer " + token}, opener)
        if status >= 300:
            raise OSError(f"Azure Monitor answered {status}")
    return len(rows)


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
