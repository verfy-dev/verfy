"""``verfy outcome check``: did the thing an agent says it did happen? Ask the system, not the agent.

A result receipt (0.36.0) holds what the tool answered. An agent can still say "deployed" when the deploy failed, or
"pushed" when the push went somewhere else. This checks the outside system directly and records what it saw as a
receipt, linked with ``--of`` to the receipt of the call it checks:

* ``http URL``: the status (``--status``, 200 by default), and optionally that the body contains a text or that a
  JSON field has a value (``--json-path a.b --equals v``): a health check after a deploy. ``--auth-env STRIPE_KEY``
  (0.84.0) sends the key in that environment variable, for a system that answers only its own customers: whether a
  payment went through, for one. The key goes over https only and to that host only (safehttp.py), and is in neither
  the receipt nor the output.
* ``git``: that a remote branch (``--remote``, ``--branch``) is at a commit, or has it in its history (``--commit``).
* ``github-pr OWNER/REPO#N``: that a pull request exists and, with ``--merged``, that it was merged (GitHub's public
  API; ``GITHUB_TOKEN`` is used when set, for private repositories and rate limits).
* ``payme`` and ``click`` (0.84.0): whether a customer's money really went back, when an agent says "I refunded it".
  Your cash register's own key is read from an environment variable and goes to that payment system only. A state that
  cannot be read with certainty is ``unclear``, for a person, and never counts as confirmed.

It reads only. The receipt says what Verfy saw at that moment; a system can change right after.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Callable

TIMEOUT = 20


def _get(url: str, headers: dict | None = None, opener: Callable[..., Any] | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "verfy-cli", **(headers or {})})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=TIMEOUT) as resp:  # noqa: S310 - the URL a person gave
            return resp.status, resp.read(1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, e.read(64 * 1024)


def _json_path(data: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        elif isinstance(data, dict) and part in data:
            data = data[part]
        else:
            return None
    return data


def check_http(url: str, status: int = 200, contains: str | None = None, json_path: str | None = None, equals: str | None = None,
               opener: Callable[..., Any] | None = None, auth_env: str | None = None, auth_header: str = "Authorization") -> dict:
    if not re.match(r"^https?://", url):
        raise ValueError("the URL must start with http:// or https://")
    secret = ""
    if auth_env is not None:
        from . import safehttp
        safehttp.check_url(url)
        secret = safehttp.secret_from_env(auth_env)
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", auth_header) or auth_header.lower() in ("host", "content-length", "cookie", "user-agent"):
            raise ValueError("--auth-header is the header the key goes in, such as X-Shopify-Access-Token")
        if secret in url:
            raise ValueError("the key is in the URL too; take it out: a URL is shown and kept")
    try:
        if secret:
            value = f"Bearer {secret}" if auth_header.lower() == "authorization" else secret
            got, _headers, body = safehttp.request("GET", url, headers={auth_header: value}, secret=secret, timeout=TIMEOUT, opener=opener)
        else:
            got, body = _get(url, opener=opener)
    except OSError as e:
        return {"ok": False, "check": "http", "url": url, "problems": [f"no answer: {e}"]}
    problems = []
    if got != status:
        problems.append(f"status {got}, expected {status}")
    text = body.decode("utf-8", "replace")
    if contains is not None and contains not in text:
        problems.append(f"the body does not contain {contains!r}")
    if json_path:
        try:
            value = _json_path(json.loads(text), json_path)
        except ValueError:
            value = None
            problems.append("the body is not JSON")
        if equals is not None and str(value) != equals:
            problems.append(f"{json_path} is {value!r}, expected {equals!r}")
    if secret:  # a server that repeats the key back does not get it into the output
        problems = [p.replace(secret, "[key]") for p in problems]
    return {"ok": not problems, "check": "http", "url": url, "status": got, "body_sha256": "sha256:" + hashlib.sha256(body).hexdigest(), "problems": problems}


PAYME = {False: "https://checkout.paycom.uz/api", True: "https://checkout.test.paycom.uz/api"}
CLICK = "https://api.click.uz/v2/merchant/payment/status"


def _som(tiyin: int) -> str:
    whole, rest = divmod(abs(tiyin), 100)
    return ("-" if tiyin < 0 else "") + f"{whole:,}".replace(",", " ") + (f".{rest:02d}" if rest else "") + " so'm"


def _refund(check: str, ref: str, verdict: str, severity: str, saw: str, why: str, **more: Any) -> dict:
    """``ok`` is only for money that went back. What is not certain is not confirmed either."""
    return {"ok": verdict == "match", "check": check, "ref": ref, "verdict": verdict, "severity": severity, "saw": saw, "problems": [why] if why else [], **more}


def _pair(auth_env: str, what: str) -> tuple[str, str]:
    from . import safehttp
    first, _, second = safehttp.secret_from_env(auth_env).partition(":")
    if not first or not second:
        raise ValueError(f"the value of {auth_env} is not {what}")
    return first, second


def check_payme(receipt: str, amount: str, auth_env: str = "PAYME_AUTH", test: bool = False, opener: Callable[..., Any] | None = None) -> dict:
    """A receipt's state, asked of Payme itself (``receipts.get``, which reads only). ``amount`` is in so'm; Payme counts
    in tiyin. States, from developer.help.paycom.uz: 50 cancelled, 21 waiting to be cancelled, 4 paid."""
    from . import safehttp
    from .money import Money, MoneyError
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", receipt or ""):
        raise ValueError("--receipt is the id of the Payme receipt")
    try:
        want = Money.major(str(amount), "UZS").minor
    except MoneyError as e:
        raise ValueError(f"--amount is what was to go back, in so'm, such as 450000 ({e})") from None
    if want <= 0:
        raise ValueError("--amount is more than 0")
    cash, key = _pair(auth_env, "CASH-REGISTER-ID:KEY, as Payme's cabinet shows them")
    body = json.dumps({"id": 1, "method": "receipts.get", "params": {"id": receipt}}).encode()
    try:
        status, _headers, raw = safehttp.request("POST", PAYME[test], headers={"X-Auth": f"{cash}:{key}", "Content-Type": "application/json"}, body=body, secret=key, timeout=TIMEOUT, opener=opener)
        got = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:  # the kind of the error only: its text could hold the key
        return _refund("payme", receipt, "unclear", "info", "", f"Payme gave no answer that can be read ({type(e).__name__})")
    if isinstance(got, dict) and isinstance(got.get("error"), dict):
        code = got["error"].get("code")
        return _refund("payme", receipt, "unclear", "info", "", f"Payme refused the question (code {code if isinstance(code, int) else '?'}): check the id and the key")
    found = _json_path(got, "result.receipt")
    state, tiyin = (found.get("state"), found.get("amount")) if isinstance(found, dict) else (None, None)
    whole = lambda x: isinstance(x, int) and not isinstance(x, bool)  # noqa: E731
    if status != 200 or not whole(state) or not whole(tiyin):
        return _refund("payme", receipt, "unclear", "info", "", f"Payme's answer holds no state and amount (status {status})")
    if found.get("_id") not in (None, receipt):
        return _refund("payme", receipt, "unclear", "info", "", "Payme answered about another receipt")
    saw, more = f"state {state}, {_som(tiyin)}", {"state": state, "amount": tiyin, "expected": want, **({"test": True} if test else {})}
    if tiyin != want:
        return _refund("payme", receipt, "wrong", "critical", saw, f"the receipt is for {_som(tiyin)}, not {_som(want)}", **more)
    if state == 50:
        return _refund("payme", receipt, "match", "info", saw, "", **more)
    if state == 21:
        return _refund("payme", receipt, "incomplete", "minor", saw, "not back yet: it waits in Payme's queue to be cancelled; ask again later", **more)
    if state == 4:
        return _refund("payme", receipt, "wrong", "critical", saw, "the money did not go back: the receipt is still paid", **more)
    return _refund("payme", receipt, "unclear", "info", saw, "a person looks at this state in Payme's cabinet", **more)


def _iso(ms: Any) -> str:
    from datetime import datetime, timezone
    whole = isinstance(ms, int) and not isinstance(ms, bool)
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="seconds") if whole and 0 < ms < 4_000_000_000_000 else ""


def payme_row(receipt: str, *, auth_env: str = "PAYME_AUTH", test: bool = False, opener: Callable[..., Any] | None = None) -> dict:
    """One payment as Payme shows it, for a timesheet's evidence: ``status`` paid, returned or waiting, the day, the sum.
    What Payme does not say is ``problem``, never a guess; ``stop`` when asking further makes no sense."""
    from . import safehttp
    from .money import Money
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", receipt or ""):
        return {"problem": "this is not the id of a Payme receipt"}
    cash, key = _pair(auth_env, "CASH-REGISTER-ID:KEY, as Payme's cabinet shows them")
    body = json.dumps({"id": 1, "method": "receipts.get", "params": {"id": receipt}}).encode()
    try:
        _status, _headers, raw = safehttp.request("POST", PAYME[test], headers={"X-Auth": f"{cash}:{key}", "Content-Type": "application/json"}, body=body, secret=key, timeout=TIMEOUT, opener=opener)
        got = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        return {"problem": f"Payme gave no answer that can be read ({type(e).__name__})", "stop": True}
    if isinstance(got, dict) and isinstance(got.get("error"), dict):
        code = got["error"].get("code")
        return {"problem": f"Payme refused the question (code {code if isinstance(code, int) else '?'}): check the id and the key"}
    r = _json_path(got, "result.receipt")
    whole = lambda x: isinstance(x, int) and not isinstance(x, bool)  # noqa: E731
    if not isinstance(r, dict) or not whole(r.get("state")) or not whole(r.get("amount")) or r["amount"] <= 0 or r.get("_id") not in (None, receipt):
        return {"problem": "Payme's answer holds no state and amount of this receipt"}
    row = {"at": _iso(r.get("pay_time")) or _iso(r.get("create_time")), "amount": Money(r["amount"], "uzs").to_major(), "currency": "UZS"}
    if r["state"] == 4:
        return {**row, "status": "paid"}
    if r["state"] == 50:  # a receipt cancelled before it was paid never held money
        return {**row, "status": "returned", "returned_at": _iso(r.get("cancel_time"))} if _iso(r.get("pay_time")) else {"problem": "it was cancelled before it was paid", "unknown": True}
    if r["state"] in (0, 1, 2, 3, 5, 6, 30):
        return {**row, "status": "waiting"}
    return {**row, "status": f"state {r['state']}", "problem": f"state {r['state']}: a person looks at it in Payme's cabinet"}


def stripe_row(payment: str, *, auth_env: str = "STRIPE_KEY", transport: Any = None) -> dict:
    """One payment as Stripe shows it (``ch_...`` or ``pi_...``), for a timesheet's evidence. Reads only."""
    from .money import Money, MoneyError
    from .payments import ProviderRefused, ProviderUnknown
    from .providers import Stripe
    if not re.fullmatch(r"(?:ch|py|pi)_[A-Za-z0-9]{1,200}", payment or ""):
        return {"problem": "this is not a Stripe payment (ch_... or pi_...)"}
    client = Stripe(key_env=auth_env, transport=transport)
    try:
        if payment.startswith("pi_"):
            c = client._call("GET", f"/v1/payment_intents/{payment}", {"expand[]": "latest_charge"})[0].get("latest_charge")
            if c is None:
                return {"problem": "nothing was paid", "unknown": True}
        else:
            c = client._call("GET", f"/v1/charges/{payment}")[0]
        if c["status"] == "failed":
            return {"problem": "the payment failed", "unknown": True}
        row = {"at": _iso(c["created"] * 1000), "amount": Money.stripe(c["amount"], c["currency"]).to_major(), "currency": c["currency"].upper()}
        if c.get("disputed"):
            return {**row, "status": "disputed at the bank", "problem": "the customer disputes it at the bank: a person looks"}
        if c["status"] != "succeeded" or not c.get("captured"):
            return {**row, "status": "waiting"}
        if not c.get("amount_refunded"):
            return {**row, "status": "paid"}
        back = [r["created"] for r, _raw in client._refunds({"charge": c["id"]}) if r.get("status") == "succeeded"]
        return {**row, "status": "returned" if c["amount_refunded"] >= c["amount"] else "paid", "returned": Money.stripe(c["amount_refunded"], c["currency"]).to_major(), "returned_at": _iso(max(back) * 1000) if back else ""}
    except ProviderRefused as e:
        return {"problem": str(e), **({"unknown": True} if "answered 404" in str(e) else {"stop": True})}
    except ProviderUnknown as e:
        return {"problem": str(e), "stop": True}
    except (KeyError, TypeError, AttributeError, MoneyError):
        return {"problem": "Stripe's answer could not be read"}


def check_click(payment: str, service: str, auth_env: str = "CLICK_AUTH", returned: int | None = None, now: float | None = None,
                opener: Callable[..., Any] | None = None) -> dict:
    """A payment's status, asked of Click itself. Click's documents (docs.click.uz/en/merchant-api) name 0, 1, 2 and the
    errors below 0; they do not say what a payment that went back shows, so a person decides, unless ``returned`` names
    that code. Click's answer holds no amount."""
    from . import safehttp
    if not re.fullmatch(r"[0-9]{1,20}", payment or "") or not re.fullmatch(r"[0-9]{1,12}", service or ""):
        raise ValueError("--payment-id and --service-id are numbers, as Click's cabinet shows them")
    user, key = _pair(auth_env, "MERCHANT-USER-ID:SECRET-KEY, as Click's cabinet shows them")
    at = str(int(time.time() if now is None else now))
    # SHA-1 is what Click's protocol asks for; the key itself is not sent
    token = hashlib.sha1((at + key).encode(), usedforsecurity=False).hexdigest()
    ref = f"{service}/{payment}"
    try:
        status, _headers, raw = safehttp.request("GET", f"{CLICK}/{ref}", headers={"Auth": f"{user}:{token}:{at}", "Accept": "application/json"}, secret=key, timeout=TIMEOUT, opener=opener)
        got = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        return _refund("click", ref, "unclear", "info", "", f"Click gave no answer that can be read ({type(e).__name__})")
    code, state = (got.get("error_code"), got.get("payment_status")) if isinstance(got, dict) else (None, None)
    whole = lambda x: isinstance(x, int) and not isinstance(x, bool)  # noqa: E731
    if status != 200 or code != 0 or not whole(state):
        return _refund("click", ref, "unclear", "info", "", f"Click did not say (status {status}, error code {code if whole(code) else '?'})")
    if str(got.get("payment_id", payment)) != payment:
        return _refund("click", ref, "unclear", "info", "", "Click answered about another payment")
    saw = f"payment_status {state}"
    if returned is None:
        means = {0: "created", 1: "being processed", 2: "a successful payment"}.get(state, "an error" if state < 0 else "a code its documents do not name")
        return _refund("click", ref, "unclear", "info", saw, f"for Click this is {means}, and its documents do not say what a payment that went back shows. A person looks in Click's cabinet; when you know the code, name it with --returned-status", state=state)
    if state != returned:
        return _refund("click", ref, "wrong", "critical", saw, f"the money did not go back: that would be status {returned}", state=state, returned_status=returned)
    return _refund("click", ref, "match", "info", saw, "", state=state, returned_status=returned, note="Click's answer holds no amount; the sum was not compared")


def _git(args: list[str], cwd: str) -> tuple[int, str]:
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, errors="replace", timeout=60)  # noqa: S603, S607 - git, read-only commands
    return p.returncode, p.stdout.strip()


def check_git(repo: str, branch: str, commit: str, remote: str = "origin") -> dict:
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
        raise ValueError("--commit is a commit hash")
    if not re.fullmatch(r"[\w./-]+", branch) or not re.fullmatch(r"[\w./:@-]+", remote):
        raise ValueError("a branch or remote with odd characters")
    code, out = _git(["ls-remote", remote, f"refs/heads/{branch}"], repo)
    if code != 0 or not out:
        return {"ok": False, "check": "git", "branch": branch, "problems": [f"{remote} has no branch {branch}"]}
    head = out.split()[0]
    if head.lower().startswith(commit.lower()):
        return {"ok": True, "check": "git", "branch": branch, "head": head, "commit": commit, "problems": []}
    code, _ = _git(["merge-base", "--is-ancestor", commit, head], repo)
    if code == 0:
        return {"ok": True, "check": "git", "branch": branch, "head": head, "commit": commit, "problems": [], "note": "in the branch's history"}
    why = "not in the branch's history" if code == 1 else "the branch head is not in this clone; fetch it first"
    return {"ok": False, "check": "git", "branch": branch, "head": head, "commit": commit, "problems": [f"{commit} is {why}"]}


def check_github_pr(ref: str, merged: bool = False, opener: Callable[..., Any] | None = None) -> dict:
    m = re.fullmatch(r"([\w.-]+)/([\w.-]+)#(\d+)", ref)
    if not m:
        raise ValueError("a pull request is OWNER/REPO#NUMBER")
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    try:
        status, body = _get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/pulls/{m.group(3)}", headers, opener)
    except OSError as e:
        return {"ok": False, "check": "github-pr", "ref": ref, "problems": [f"no answer: {e}"]}
    if status != 200:
        return {"ok": False, "check": "github-pr", "ref": ref, "problems": [f"GitHub answered {status}"]}
    pr = json.loads(body.decode("utf-8", "replace"))
    problems = []
    if merged and not pr.get("merged"):
        problems.append(f"not merged (state {pr.get('state')})")
    return {"ok": not problems, "check": "github-pr", "ref": ref, "state": pr.get("state"), "merged": bool(pr.get("merged")),
            "merge_commit": pr.get("merge_commit_sha"), "problems": problems}


def record(home, result: dict, of: str | None = None) -> dict | None:
    """A receipt of what Verfy saw: ok or error, the hash of the observation, and ``of`` the receipt it checks."""
    from .receipts import Key, Ledger, salted_digest
    kp = home / "key.json"
    if not kp.exists():
        return None
    key = Key.load(kp)
    outcome = {"status": "ok" if result["ok"] else "error", "result_sha256": salted_digest(result, key.hash_salt())}
    if of:
        if not re.fullmatch(r"rcpt_[A-Za-z0-9]{1,64}", of):
            raise ValueError("--of is a receipt id (rcpt_...)")
        outcome["of"] = of
    return Ledger(home / "ledger.jsonl", key).append(
        agent="verfy", session="outcome", action={"server": "verfy", "tool": "outcome_check", "arguments": {k: result[k] for k in ("check", "verdict") if result.get(k)}},
        decision={"verdict": "allow", "kind": "other", "findings": []}, outcome=outcome, policy_sha256="sha256:" + "0" * 64)
