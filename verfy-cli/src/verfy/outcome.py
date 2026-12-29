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

It reads only. The receipt says what Verfy saw at that moment; a system can change right after.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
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


def _git(args: list[str], cwd: str) -> tuple[int, str]:
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=60)  # noqa: S603, S607 - git, read-only commands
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
        agent="verfy", session="outcome", action={"server": "verfy", "tool": "outcome_check", "arguments": {"check": result.get("check")}},
        decision={"verdict": "allow", "kind": "other", "findings": []}, outcome=outcome, policy_sha256="sha256:" + "0" * 64)
