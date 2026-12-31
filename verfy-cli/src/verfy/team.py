"""Verfy Cloud client: enroll this device, upload receipts, propose lock updates
and pull the team policy and approved locks.

The hook and the gateway never call the team service themselves. The gateway
calls it only for the approval queue, when the policy says ``"on_ask": "team"``;
if the service cannot be reached the call is refused. After writing a receipt
they call ``sync_soon``: on a device enrolled with automatic upload it starts
``verfy sync`` as a separate background process, at most every five minutes.
The guard and the local ledger keep working when the team service is down;
``verfy sync`` uploads whatever is waiting the next time it runs.

* Only HTTPS endpoints are accepted (plain http only for localhost, for
  development).
* The device token is stored in ``~/.verfy/team.json`` with mode 0600 and
  sent only in the Authorization header. It is never printed.
* The private signing key never leaves this machine: enrollment sends the
  public key, and the server verifies receipts with it.
* Receipts are uploaded exactly as signed. By default they carry only hashes
  of arguments and results; a ledger written with ``include_args`` is refused
  unless ``--allow-args`` is given. Two kinds of receipt hold their few facts in the open and are uploaded: deals (hashes
  and ids) and payments made with ``Recorder.pay`` (order, charge and line ids, quantity, amount, currency; payments.py).
"""

from __future__ import annotations

import json
import os
import platform
import random
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from ._util import redact
from .fileio import atomic_write
from .deals import is_reference
from .payments import is_payment_facts
from .receipts import Key, b64u, read_ledger, receipt_hash

BATCH_MAX = 500
SYNC_EVERY = 300  # seconds between automatic uploads
STOP_EVERY = 60  # seconds between checks for the team's stop (Verfy Cloud: Stop every agent)
TEAM_STOP = "team-stop.json"
SYNC_LOG_MAX = 1_000_000
TIMEOUT = 15.0
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class TeamError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


def check_endpoint(url: str) -> str:
    u = urlparse(url.strip())
    if u.scheme not in ("https", "http") or not u.hostname:
        raise TeamError("the team URL must look like https://verfy.example.com")
    if u.scheme == "http" and u.hostname not in LOCAL_HOSTS:
        raise TeamError("refusing plain http for a non-local team URL; use https")
    if u.username or u.password:
        raise TeamError("the team URL must not contain a username or password")
    return f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"


def team_file(home: Path) -> Path:
    return home / "team.json"


def load_team(home: Path) -> dict | None:
    p = team_file(home)
    if not p.exists():
        return None
    data = json.loads(p.read_text("utf-8"))
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("url", "token", "kid", "device_id")):
        raise TeamError(f"{p} is damaged; run `verfy team enroll` again")
    return data


def save_team(home: Path, data: dict) -> None:
    atomic_write(team_file(home), json.dumps(data, indent=2, sort_keys=True) + "\n", mode=0o600)
    try:
        os.chmod(team_file(home), 0o600)
    except OSError:
        pass


Transport = Callable[[str, str, dict | None, dict], tuple[int, Any]]


def http_transport(method: str, url: str, body: dict | None, headers: dict) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Content-Type": "application/json", "Accept": "application/json", "User-Agent": "verfy-cli", **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 - scheme checked in check_endpoint
            raw = resp.read(8 * 1024 * 1024)
            return resp.status, json.loads(raw or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read(64 * 1024)
        try:
            return e.code, json.loads(raw or b"null")
        except json.JSONDecodeError:
            return e.code, {"title": raw.decode("utf-8", "replace")[:200]}
    except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as e:
        raise TeamError(f"cannot reach the team service: {getattr(e, 'reason', e)}") from None


def _problem(status: int, body: Any) -> TeamError:
    if status == 402 and isinstance(body, dict):  # 0.84.0: this service is not in the organization's plan
        return TeamError(" ".join(str(body[k]) for k in ("title", "detail") if body.get(k)) or "not in your organization's plan", status, body.get("code"))
    if isinstance(body, dict):
        msg = body.get("detail") or body.get("title") or json.dumps(body)[:200]
        return TeamError(f"team service answered {status}: {msg}", status, body.get("code"))
    return TeamError(f"team service answered {status}", status)


class TeamClient:
    def __init__(self, url: str, token: str | None = None, transport: Transport | None = None,
                 retries: int = 3, sleep: Callable[[float], None] = time.sleep):
        self.url = check_endpoint(url)
        self.token = token
        self.transport = transport or http_transport
        self.retries = retries
        self.sleep = sleep

    def call(self, method: str, path: str, body: dict | None = None) -> Any:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                status, data = self.transport(method, self.url + path, body, headers)
            except TeamError as e:
                last = e
            else:
                if 200 <= status < 300:
                    return data
                if status in (429, 500, 502, 503, 504):
                    last = _problem(status, data)
                else:
                    raise _problem(status, data)
            if attempt < self.retries - 1:
                self.sleep(min(30.0, (2 ** attempt) + random.random()))
        assert last is not None
        raise last


def enroll(home: Path, url: str, code: str, key: Key, name: str | None = None, transport: Transport | None = None,
           auto_sync: bool = True) -> dict:
    client = TeamClient(url, transport=transport)
    res = client.call("POST", "/api/v1/devices/enroll", {
        "code": code.strip(),
        "public_key": b64u(key.public),
        "kid": key.kid,
        "name": (name or socket.gethostname())[:80],
        "platform": f"{platform.system()} {platform.machine()}"[:80],
    })
    if not isinstance(res, dict) or not isinstance(res.get("token"), str) or not isinstance(res.get("device_id"), str):
        raise TeamError("enrollment answer is missing the device token")
    data = {"url": client.url, "token": res["token"], "device_id": res["device_id"], "kid": key.kid, "org": str(res.get("org_name", "")),
            "auto_sync": auto_sync}
    save_team(home, data)
    return data


def _state_path(home: Path) -> Path:
    return home / "sync-state.json"


def sync(home: Path, ledger_path: Path, key: Key, *, allow_args: bool = False, transport: Transport | None = None) -> dict:
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    if team["kid"] != key.kid:
        raise TeamError("the signing key changed since enrollment; enroll this key again")
    receipts = read_ledger(ledger_path)
    state_p = _state_path(home)
    state = json.loads(state_p.read_text("utf-8")) if state_p.exists() else {}
    done = int(state.get("uploaded_seq", -1))
    if done >= 0 and done < len(receipts) and state.get("head") != receipt_hash(receipts[done]):
        raise TeamError("the local ledger no longer matches what was uploaded (edited or replaced); run `verfy ledger verify`")
    pending = receipts[done + 1:]
    if not allow_args and any(isinstance(r.get("action"), dict) and "args" in r["action"] and not is_reference(r["action"]["args"])
                              and not is_payment_facts(r["action"]["args"]) for r in pending):
        raise TeamError("some receipts contain tool arguments (include_args); pass --allow-args to upload them anyway")
    client = TeamClient(team["url"], team["token"], transport=transport)
    accepted = duplicates = 0
    for i in range(0, len(pending), BATCH_MAX):
        batch = pending[i:i + BATCH_MAX]
        res = client.call("POST", "/api/v1/receipts/batch", {"receipts": batch})
        accepted += int(res.get("accepted", 0))
        duplicates += int(res.get("duplicates", 0))
        last = batch[-1]
        state = {"uploaded_seq": last["seq"], "head": receipt_hash(last)}
        atomic_write(state_p, json.dumps(state) + "\n")
    return {"uploaded": len(pending), "accepted": accepted, "duplicates": duplicates, "head_seq": state.get("uploaded_seq", done)}


def set_auto_sync(home: Path, on: bool) -> dict:
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    team["auto_sync"] = on
    save_team(home, team)
    return team


def sync_soon(home: Path, now: float | None = None, start: Callable[[Path], bool] | None = None) -> bool:
    """Start `verfy sync` in the background, at most every SYNC_EVERY seconds, on a device enrolled with
    automatic upload (devices enrolled before 0.8.0 have it off until `verfy team auto-sync on`).

    Called by the hook and the gateway after each receipt, so it never goes online itself and never raises."""
    try:
        team = load_team(home)
        if not team or team.get("auto_sync") is not True:
            return False
        now = time.time() if now is None else now
        mark = home / "sync-soon.json"
        try:
            last = float(json.loads(mark.read_text("utf-8")).get("started_at", 0))
        except (OSError, ValueError, AttributeError, TypeError):
            last = 0.0
        if 0 <= now - last < SYNC_EVERY:
            return False
        atomic_write(mark, json.dumps({"started_at": now}) + "\n")
        return (start or _start_sync)(home)
    except Exception:  # noqa: BLE001 (a failed upload must never break the guard)
        return False


def stop_soon(home: Path, now: float | None = None, start: Callable[[Path], bool] | None = None) -> bool:
    """Check in the background, at most every STOP_EVERY seconds, whether the team stopped every agent in Verfy Cloud.
    Called by the hook and the gateway on an enrolled device, so a team's stop reaches it within a minute of use."""
    try:
        if not load_team(home):
            return False
        now = time.time() if now is None else now
        mark = home / "stop-check.json"
        try:
            last = float(json.loads(mark.read_text("utf-8")).get("started_at", 0))
        except (OSError, ValueError, AttributeError, TypeError):
            last = 0.0
        if 0 <= now - last < STOP_EVERY:
            return False
        atomic_write(mark, json.dumps({"started_at": now}) + "\n", durable=False)
        return (start or _start_stop_check)(home)
    except Exception:  # noqa: BLE001 (the guard never breaks on this)
        return False


def _start_stop_check(home: Path) -> bool:
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "env": {**os.environ, "VERFY_HOME": str(home)}}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    try:
        subprocess.Popen([sys.executable, "-m", "verfy", "team", "stop-check"], **kw)  # noqa: S603
    except OSError:
        return False
    return True


def check_stop(home: Path, transport: Transport | None = None) -> dict | None:
    """Ask Verfy Cloud whether the team stopped every agent, and keep the answer in team-stop.json (control.py reads
    it). An older Verfy Cloud without the endpoint leaves things as they are."""
    try:
        res = _client(home, transport).call("GET", "/api/v1/stop")
    except TeamError as e:
        if "404" in str(e):
            return None
        raise
    stop = res.get("stop") if isinstance(res, dict) else None
    path = home / TEAM_STOP
    if isinstance(stop, dict):
        entry = {"by": "team", **{k: str(stop[k])[:200] for k in ("at", "reason", "by_name") if stop.get(k)}}
        atomic_write(path, json.dumps({"all": entry}, indent=2) + "\n")
        return entry
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    return None


def _start_sync(home: Path) -> bool:
    log = home / "sync.log"
    if log.exists() and log.stat().st_size > SYNC_LOG_MAX:
        log.replace(home / "sync.log.1")
    out = open(log, "a", encoding="utf-8")  # noqa: SIM115 (the child owns it)
    out.write(f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} automatic upload\n")
    out.flush()
    # the standalone build accepts `-m verfy` too
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": out, "stderr": subprocess.STDOUT, "env": {**os.environ, "VERFY_HOME": str(home)}}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    try:
        subprocess.Popen([sys.executable, "-m", "verfy", "sync"], **kw)  # noqa: S603
    except OSError:
        return False
    finally:
        out.close()
    return True


def propose_lock(home: Path, server: str, definition: dict, digest_: str, transport: Transport | None = None) -> dict:
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    client = TeamClient(team["url"], team["token"], transport=transport)
    return client.call("POST", "/api/v1/locks/propose", {"server_id": server, "tool_name": definition["name"], "digest": digest_, "definition": definition})


def request_approval(home: Path, server: str, tool: str, kind: str, args_sha256: str, findings: list[dict], ttl: int,
                     transport: Transport | None = None) -> dict:
    """Put one call in the team's approval queue. Only the hash of the arguments is sent."""
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    client = TeamClient(team["url"], team["token"], transport=transport, retries=2)
    sent = [{"rule": f["rule"], "verdict": f["verdict"], "message": redact(str(f.get("message", "")))[:500]}
            for f in findings if f.get("verdict") in ("ask", "deny")][:20]
    return client.call("POST", "/api/v1/approvals", {"server_id": server[:200], "tool_name": tool[:200], "kind": kind[:40],
                                                     "args_sha256": args_sha256, "findings": sent, "ttl_seconds": ttl})


def team_url(home: Path) -> str:
    """The Verfy Cloud address this device is enrolled with, or an empty string."""
    team = load_team(home)
    return str((team or {}).get("url") or "")


def approval_status(home: Path, approval_id: str, transport: Transport | None = None) -> dict:
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    return TeamClient(team["url"], team["token"], transport=transport, retries=2).call("GET", f"/api/v1/approvals/{approval_id}")


def pull(home: Path, transport: Transport | None = None) -> dict:
    """Fetch the current team policy and approved locks."""
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    client = TeamClient(team["url"], team["token"], transport=transport)
    policy = client.call("GET", "/api/v1/policies/current")
    locks = client.call("GET", "/api/v1/locks?status=approved")
    return {"policy": policy, "locks": locks}


def _client(home: Path, transport: Transport | None = None) -> TeamClient:
    team = load_team(home)
    if team is None:
        raise TeamError("this device is not enrolled; run `verfy team enroll`")
    return TeamClient(team["url"], team["token"], transport=transport, retries=2)


def spend_mandate(home: Path, mandate: dict, amount: float, transport: Transport | None = None, *, key: str | None = None,
                  currency: str | None = None, merchant: str | None = None) -> dict:
    """Count one payment against a task mandate's budget held in Verfy Cloud (0.51.0): ``{"allowed", "spent",
    "budget"}``. The mandate must be signed by an enrolled device of this organization. From 0.54.0 each payment has an
    idempotency ``key``: sent again (a retry), it is counted once and answered as the first time (``"replayed"``)."""
    body: dict[str, Any] = {"mandate": mandate, "amount": amount}
    body.update({k: v for k, v in (("key", key), ("currency", currency), ("merchant", merchant)) if v})
    return _client(home, transport).call("POST", "/api/v1/mandates/spend", body)


def mandate_payments(home: Path, mandate_id: str, transport: Transport | None = None) -> dict:
    """Every payment under one mandate this organization holds in Verfy Cloud, allowed or refused (0.54.0)."""
    return _client(home, transport).call("POST", "/api/v1/mandates/payments", {"mandate_id": mandate_id})


def revoke_mandates(home: Path, revocations: dict, transport: Transport | None = None) -> dict:
    """Send the owner's signed list of withdrawn mandates to Verfy Cloud (0.53.0), so every machine of the
    organization sees it at its next action."""
    return _client(home, transport).call("POST", "/api/v1/mandates/revoke", {"list": revocations})


def mandate_status(home: Path, ids: list[str], transport: Transport | None = None) -> list[str]:
    """Which of these mandate ids the organization's owner withdrew, as Verfy Cloud knows it now."""
    return list(_client(home, transport).call("POST", "/api/v1/mandates/status", {"ids": ids}).get("revoked") or [])


def publish_passport_revocations(home: Path, revocations: dict, transport: Transport | None = None) -> dict:
    """Publish an issuer's signed passport revocation list in Verfy Cloud, where anyone can read it."""
    return _client(home, transport).call("POST", "/api/v1/passports/revocations", {"list": revocations})


def publish_record(home: Path, body: dict, transport: Transport | None = None) -> dict:
    """Show an agent's work record on its Verfy Exchange page (``{"record": ...}``), or take it off (``{"withdraw": did}``)."""
    return _client(home, transport).call("POST", "/api/v1/passports/records", body)


def passport_revocations(url: str, issuer: str, transport: Transport | None = None) -> dict | None:
    """The newest list of passports ``issuer`` withdrew, as published in Verfy Cloud at ``url`` (no account needed)."""
    import urllib.parse
    data = TeamClient(url, None, transport=transport, retries=2).call("GET", "/api/v1/passports/revocations/" + urllib.parse.quote(issuer, safe=":"))
    return data.get("list") if isinstance(data, dict) else None


def send_dispute(home: Path, record: dict, transport: Transport | None = None) -> dict:
    """Put a record from `verfy dispute open` on the team's Disputes page in Verfy Cloud, where an owner or admin can
    name an arbitrator. The record is sent whole: its claim, its findings and the one receipt it is about."""
    return _client(home, transport).call("POST", "/api/v1/disputes", {"record": record})


SHARE_KINDS = ("receipt", "agent")


def create_share(home: Path, kind: str, *, receipt_hash: str | None = None, expires_in_days: int | None = None,
                 label: str | None = None, transport: Transport | None = None) -> dict:
    """Ask Verfy Cloud for a link anyone can open: one receipt of this device (by its hash), or this device's whole
    record ("agent"). The receipt must be uploaded already. Returns ``{"id", "kind", "url", "expires_at"}``."""
    if kind not in SHARE_KINDS:
        raise TeamError(f"a share is a {' or '.join(SHARE_KINDS)}")
    body: dict[str, Any] = {"kind": kind}
    if kind == "receipt":
        if not isinstance(receipt_hash, str) or not receipt_hash.startswith("sha256:") or len(receipt_hash) != 71:
            raise TeamError("a receipt share needs the receipt's sha256: hash")
        body["receipt_hash"] = receipt_hash
    if expires_in_days is not None:
        if isinstance(expires_in_days, bool) or not isinstance(expires_in_days, int) or not 1 <= expires_in_days <= 3650:
            raise TeamError("expires_in_days must be a whole number from 1 to 3650")
        body["expires_in_days"] = expires_in_days
    if label:
        body["label"] = str(label)[:80]
    # a retried POST could make a second link, so one retry at most
    res = _client(home, transport).call("POST", "/api/v1/shares", body)
    url = res.get("url") if isinstance(res, dict) else None
    u = urlparse(url) if isinstance(url, str) else None
    if u is None or not u.hostname or (u.scheme != "https" and u.hostname not in LOCAL_HOSTS) or not re.fullmatch(r"/[ra]/vs_[A-Za-z0-9_-]{32}", u.path):
        raise TeamError("the team service did not answer with a share link")
    return {"id": res.get("id"), "kind": res.get("kind", kind), "url": url, "expires_at": res.get("expires_at")}


def attest_incident(home: Path, hashes: list[str], transport: Transport | None = None) -> dict:
    """Ask Verfy Cloud to attest an incident pack: send the receipts' hashes, in order (never the receipts), and get
    back Verfy's signed statement of which of them it holds for this organization and since when."""
    if not hashes or len(hashes) > 10000 or not all(isinstance(h, str) and h.startswith("sha256:") and len(h) == 71 for h in hashes):
        raise TeamError("an attestation needs 1 to 10000 receipt hashes")
    res = _client(home, transport).call("POST", "/api/v1/incidents/attest", {"hashes": hashes})
    st = res.get("attestation") if isinstance(res, dict) else None
    if not isinstance(st, dict) or st.get("type") != "incident":
        raise TeamError("the team service did not answer with an attestation")
    return res


def registry_report(home: Path, pins: list[str], transport: Transport | None = None) -> int:
    """Tell Verfy Registry which tool pins this team has: SHA-256 pins only, never names or definitions."""
    client = _client(home, transport)
    stored = 0
    uniq = sorted(set(pins))
    for i in range(0, len(uniq), 500):
        res = client.call("POST", "/api/v1/registry/report", {"pins": uniq[i:i + 500]})
        stored += int((res or {}).get("stored", 0))
    return stored


def registry_lookup(home: Path, pins: list[str], transport: Transport | None = None) -> dict[str, dict]:
    """``{pin: {orgs, first_seen, yours}}``; ``orgs`` is None when fewer than 3 organizations reported the pin."""
    client = _client(home, transport)
    out: dict[str, dict] = {}
    uniq = sorted(set(pins))
    for i in range(0, len(uniq), 500):
        res = client.call("POST", "/api/v1/registry/lookup", {"pins": uniq[i:i + 500]})
        for row in (res or {}).get("pins", []):
            if isinstance(row, dict) and isinstance(row.get("pin"), str):
                out[row["pin"]] = {"orgs": row.get("orgs"), "first_seen": row.get("first_seen"), "yours": bool(row.get("yours"))}
    return out
