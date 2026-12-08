"""Verfy as a Guardian for the OWASP Agent Control Standard (ACS v0.1.0): ``verfy acs serve``.

ACS is a wire format: an agent framework (the Observed Agent) sends each step of its work to a Guardian over JSON-RPC
2.0 and waits for allow, deny, modify, ask or defer. ``verfy acs serve`` answers with Verfy's own guard: the rules and
policy in force on this computer, the checks of scripts and of programs never seen before, and a signed receipt for
every tool call it judges. Any framework with an ACS adapter can then use Verfy without a Verfy hook of its own.

What it implements of ACS v0.1.0 (github.com/GenAI-Security-Project/agent-control-standard, specification/v0.1.0):

* HTTP, one JSON-RPC 2.0 request per POST. A batch gets ``-32600``, which section 3 allows.
* ``handshake/hello``: a ServerHello that evaluates every hook with a decision (0.55.0; ``acs_steps.py``), signs with
  HMAC-SHA256, fails closed (``on_decision_failure: deny``) and accepts the ``acs-core`` and ``acs-audit`` profiles a
  client asks for (self-declared: ACS v0.1.0 has no official conformance suite yet).
* ``system/ping``: always allow, never needs a signature (section 13).
* ``steps/toolCallRequest`` (and ``protocols/MCP/tools/call``): Verfy decides allow, deny or ask. ``ask`` carries
  ``ask_details`` for a person; with ``ask_as="defer"`` it is a DEFER for human approval, with ``ask_as="deny"`` a deny,
  for clients that cannot pause (section 9.2).
* Every other ``steps/*`` hook: judged by ``acs_steps.Steps`` (memory and retrieval poisoning, secrets masked with
  MODIFY, skills that changed, subagents under their parent's marks); the audit-only hooks are recorded.
* SessionContext (section 8): each step is a ContextEntry in the session's hash chain, with ``request_hash``; the head
  is in every steps/* answer as ``chain_hash``, and a request that names another head is denied (``chain_mismatch``).
* Signatures (section 10): HMAC-SHA256 with a per-session key, HKDF-SHA256 of a secret of at least 32 bytes with the
  ``session_id`` as info; the signed input is the JCS form of the envelope without its signature; the value is
  canonical base64. Every request except ``system/ping`` must be signed; every answer is signed with the key the
  request named, except an error about an unknown ``key_id``.
* Replay (section 10.3): a ``timestamp`` outside the skew window, a ``request_id`` seen before in the session and a
  ``nonce`` seen before are refused with the codes of section 17.1.

Not implemented: provenance (accepted, never required: no ACS-Provenance), wrapped A2A methods and MCP methods other
than tools/call, the stdio transport, ACS-Trace and ACS-Inspect, and the asymmetric and post-quantum signature
algorithms (no ACS-Crypto). ACS v0.1.0 has no official conformance suite; docs/ACS.md lists each requirement and how
Verfy's tests check it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .canonical import canonical_bytes

ACS_VERSION = "0.1.0"
ALGORITHM = "HMAC-SHA256"
SKEW_MS = 300_000
TIMEOUT_MS = 5_000
MAX_BODY = 1 << 20
from .acs_steps import AUDIT_ONLY, DECIDING, Steps  # noqa: E402

EVALUATED = [*DECIDING, "protocols/MCP/tools/call"]
PROFILES = ("acs-core", "acs-audit")
NAMESPACES = ("steps/", "protocols/", "agbom/", "trace/", "system/", "handshake/", "wrapped:")

# JSON-RPC 2.0 and ACS section 17.1
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603
SESSION_REFUSED, UNSUPPORTED_VERSION = -32000, -32001
SIGNATURE_INVALID, REPLAY_DETECTED, TIMESTAMP_OUT_OF_WINDOW = -32004, -32005, -32006


class AcsError(Exception):
    def __init__(self, code: int, message: str, data: dict | None = None, signable: bool = True):
        super().__init__(message)
        self.code, self.message, self.data, self.signable = code, message, data, signable


# ---------------------------------------------------------------- signatures (section 10)

def hkdf_sha256(secret: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 with SHA-256 and no salt (a string of 32 zero bytes), as section 10 sets for the per-session key."""
    prk = hmac.new(b"\x00" * 32, secret, hashlib.sha256).digest()
    out, block, n = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([n]), hashlib.sha256).digest()
        out, n = out + block, n + 1
    return out[:length]


def session_key(secret: bytes, session_id: str) -> bytes:
    """The HMAC key of one session: ``session_id`` exactly as the request carries it, not normalized."""
    return hkdf_sha256(secret, session_id.encode("utf-8"))


def _container(env: dict) -> str:
    return "params" if "method" in env else "error" if "error" in env else "result"


def signing_input(env: dict) -> bytes:
    """JCS (RFC 8785) of the envelope with the signature removed from its container (params, result or error)."""
    key = _container(env)
    inner = env.get(key)
    if not isinstance(inner, dict):
        raise ValueError(f"the envelope's {key} is not an object")
    return canonical_bytes({**env, key: {k: v for k, v in inner.items() if k != "signature"}})


def _b64(value: Any) -> bytes | None:
    """The bytes of a signature value, only in its one canonical base64 spelling."""
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == value else None


def sign(env: dict, key: bytes, key_id: str) -> dict:
    """Sign the envelope in place with HMAC-SHA256 under ``key`` (already the session key) and return it."""
    mac = hmac.new(key, signing_input(env), hashlib.sha256).digest()
    env[_container(env)]["signature"] = {"algorithm": ALGORITHM, "value": base64.b64encode(mac).decode("ascii"), "key_id": key_id}
    return env


def verify(env: dict, key: bytes) -> bool:
    inner = env.get(_container(env))
    sig = inner.get("signature") if isinstance(inner, dict) else None
    if not isinstance(sig, dict) or sig.get("algorithm") != ALGORITHM:
        return False
    given = _b64(sig.get("value"))
    if given is None:
        return False
    try:
        want = hmac.new(key, signing_input(env), hashlib.sha256).digest()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(want, given)


# ---------------------------------------------------------------- secrets file

def default_label() -> str:
    """A key_id label for a new secret: the month it was made, so a rotation gets a new label."""
    return "verfy-" + datetime.now(timezone.utc).strftime("%Y-%m")


def new_store(label: str) -> dict:
    """A new store with one random 32-byte secret under ``label``."""
    return {"v": "verfy.acs-secrets/1", "keys": {label: base64.b64encode(secrets.token_bytes(32)).decode("ascii")}, "sign_with": label}


def write_store(path: Path, store: dict) -> None:
    """Save the store at once, readable by this user only (0600 where the system has modes)."""
    from .fileio import atomic_write
    atomic_write(path, json.dumps(store, indent=2) + "\n", mode=0o600)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def load_store(path: Path) -> dict[str, bytes]:
    """The secrets in the store, by key_id label; each must be base64 of at least 32 bytes."""
    data = json.loads(path.read_text("utf-8"))
    keys = {}
    for label, value in (data.get("keys") or {}).items():
        raw = _b64(value)
        if raw is None or len(raw) < 32:
            raise ValueError(f"the entry {label!r} in {path} is not base64 of at least 32 bytes")
        keys[str(label)] = raw
    if not keys:
        raise ValueError(f"{path} holds no key")
    return keys


def store_label(path: Path) -> str:
    """The key_id label this side signs with: ``sign_with``, or the first label in the store."""
    data = json.loads(path.read_text("utf-8"))
    labels = [str(k) for k in (data.get("keys") or {})]
    if not labels:
        raise ValueError(f"{path} holds no key")
    return str(data["sign_with"]) if data.get("sign_with") in labels else labels[0]


# ---------------------------------------------------------------- the Guardian

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
        return isinstance(value, str)
    except ValueError:
        return False


def _ts_ms(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        return None
    return t.timestamp() * 1000


class Guardian:
    """Answers ACS envelopes. ``evaluate(payload, session, agent)`` judges one ``toolCallRequest`` payload and returns
    ``{"verdict", "reason", "findings", "receipts"}``; the default runs Verfy's hook machinery (verfy_evaluate)."""

    def __init__(self, keys: dict[str, bytes], *, evaluate: Callable[[dict, str, str], dict] | None = None,
                 ask_as: str = "ask", skew_ms: int = SKEW_MS, clock: Callable[[], float] = time.time, version: str = "",
                 home: Path | None = None, record: Callable[..., Any] | None = None, modify: bool = True):
        if not keys:
            raise ValueError("an ACS Guardian needs at least one HMAC secret")
        if ask_as not in ("ask", "deny", "defer"):
            raise ValueError("ask_as is ask, defer or deny")
        self.steps = Steps(home, record, modify)
        self.keys, self.ask_as, self.skew_ms, self.clock = keys, ask_as, skew_ms, clock
        self.evaluate = evaluate or verfy_evaluate
        self.version = version
        self.seen_ids: "OrderedDict[tuple[str, str], None]" = OrderedDict()
        self.seen_nonces: "OrderedDict[str, float]" = OrderedDict()
        self.lock = threading.Lock()

    # -- one request

    def handle(self, body: bytes) -> dict:
        try:
            env = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._error(None, PARSE_ERROR, "Parse error", None)
        if isinstance(env, list):
            return self._error(None, INVALID_REQUEST, "Invalid Request: this Guardian does not take batches; send one request at a time", None)
        if not isinstance(env, dict) or env.get("jsonrpc") != "2.0" or not isinstance(env.get("method"), str) \
                or "id" not in env or not isinstance(env.get("id"), (str, int, float)) or isinstance(env.get("id"), bool):
            rid = env.get("id") if isinstance(env, dict) and isinstance(env.get("id"), (str, int)) else None
            return self._error(rid, INVALID_REQUEST, "Invalid Request", None)
        rid, method = env["id"], env["method"]
        params = env.get("params")
        if method == "system/ping":
            return self._ping(rid, params)
        if not method.startswith(NAMESPACES):
            return self._error(rid, METHOD_NOT_FOUND, f"Method not found: {method}", None)
        try:
            meta, key, kid = self._check(env)
        except AcsError as e:
            ctx = self._sign_ctx(env) if e.signable else None
            return self._error(rid, e.code, e.message, ctx, e.data)
        try:
            if method == "handshake/hello":
                result = self._hello(params)
            elif method == "protocols/MCP/tools/call":
                result = self._mcp_call(params, meta)
            elif method.startswith("steps/"):
                result = self._step(method, params, meta)
            else:
                raise AcsError(METHOD_NOT_FOUND, f"Method not found: {method} (this Guardian evaluates steps/* and protocols/MCP/tools/call)")
        except AcsError as e:
            return self._error(rid, e.code, e.message, (key, kid), e.data)
        return sign({"jsonrpc": "2.0", "id": rid, "result": result}, key, kid)

    # -- checks every signed request passes

    def _check(self, env: dict) -> tuple[dict, bytes, str]:
        p = env.get("params")
        if not isinstance(p, dict):
            raise AcsError(INVALID_PARAMS, "Invalid params: params must be an object", signable=False)
        meta = p.get("metadata")
        missing = [k for k in ("acs_version", "request_id", "timestamp", "metadata", "payload") if k not in p]
        if missing or not isinstance(meta, dict) or not isinstance(p.get("payload"), dict):
            raise AcsError(INVALID_PARAMS, "Invalid params: " + (f"missing {', '.join(missing)}" if missing else "metadata and payload must be objects"), signable=False)
        if not isinstance(meta.get("agent_id"), str) or not isinstance(meta.get("session_id"), str) or not meta["session_id"]:
            raise AcsError(INVALID_PARAMS, "Invalid params: metadata needs agent_id and session_id", signable=False)
        if not _uuid(p.get("request_id")):
            raise AcsError(INVALID_PARAMS, "Invalid params: request_id must be a UUID", signable=False)
        sig = p.get("signature")
        if not isinstance(sig, dict):
            raise AcsError(SIGNATURE_INVALID, "SIGNATURE_INVALID: the request is not signed", {"reason": "missing_signature", "message": "Every request except system/ping must carry an HMAC-SHA256 signature."}, signable=False)
        kid = sig.get("key_id")
        secret = self.keys.get(kid) if isinstance(kid, str) else None
        if secret is None:
            raise AcsError(SIGNATURE_INVALID, "SIGNATURE_INVALID: unknown key_id", {"reason": "unknown_key_id", "message": "No configured secret has this key_id."}, signable=False)
        key = session_key(secret, meta["session_id"])
        if not verify(env, key):
            raise AcsError(SIGNATURE_INVALID, "SIGNATURE_INVALID: the signature does not cover this envelope", {"reason": "bad_signature", "message": "HMAC-SHA256 over the JCS form of the envelope did not match."}, signable=False)
        if not re.fullmatch(r"0\.1\.\d+", str(p["acs_version"])):
            raise AcsError(UNSUPPORTED_VERSION, f"UNSUPPORTED_VERSION: {p['acs_version']}", {"reason": "unsupported_version", "supported_versions": [ACS_VERSION]})
        ts = _ts_ms(p["timestamp"])
        now = self.clock() * 1000
        if ts is None or abs(now - ts) > self.skew_ms:
            raise AcsError(TIMESTAMP_OUT_OF_WINDOW, "TIMESTAMP_OUT_OF_WINDOW", {"reason": "timestamp_out_of_window", "skew_window_ms": self.skew_ms})
        with self.lock:
            ident = (meta["session_id"], p["request_id"])
            if ident in self.seen_ids:
                raise AcsError(REPLAY_DETECTED, "REPLAY_DETECTED: request_id already seen in this session", {"reason": "duplicate_request_id"})
            nonce = p.get("nonce")
            if isinstance(nonce, str) and nonce in self.seen_nonces:
                raise AcsError(REPLAY_DETECTED, "REPLAY_DETECTED: nonce already seen", {"reason": "duplicate_nonce"})
            self.seen_ids[ident] = None
            if isinstance(nonce, str):
                self.seen_nonces[nonce] = now
            while len(self.seen_ids) > 100_000:
                self.seen_ids.popitem(last=False)
            while self.seen_nonces and (len(self.seen_nonces) > 100_000 or next(iter(self.seen_nonces.values())) < now - 2 * self.skew_ms):
                self.seen_nonces.popitem(last=False)
        return meta, key, kid

    def _sign_ctx(self, env: dict) -> tuple[bytes, str] | None:
        p = env.get("params") if isinstance(env.get("params"), dict) else {}
        sig = p.get("signature") if isinstance(p.get("signature"), dict) else {}
        sess = (p.get("metadata") or {}).get("session_id") if isinstance(p.get("metadata"), dict) else None
        kid = sig.get("key_id")
        if isinstance(kid, str) and kid in self.keys and isinstance(sess, str) and sess:
            return session_key(self.keys[kid], sess), kid
        return None

    # -- answers

    def _result(self, params: dict, decision: str, **extra: Any) -> dict:
        out = {"type": "final", "acs_version": ACS_VERSION, "request_id": params["request_id"], "decision": decision}
        out.update({k: v for k, v in extra.items() if v not in (None, [], {})})
        return out

    def _step(self, method: str, params: dict, meta: dict) -> dict:
        """One steps/* hook: the chain check, the decision, then the step joins the session's chain."""
        session = str(meta["session_id"])
        state = meta.get("session_state") if isinstance(meta.get("session_state"), dict) else {}
        claimed, head = state.get("chain_hash"), self.steps.chains.head(session)
        if isinstance(claimed, str) and head is not None and claimed != head:
            result = self._result(params, "deny", reasoning="The chain head this request names is not the Guardian's: a step was added, lost or changed.",
                                  reason_codes=["chain_mismatch"], chain_hash=head)
            return result
        if method == "steps/toolCallRequest":
            result = self._tool_call(params, meta)
            self.steps.requests[str(params["request_id"])] = params["payload"]
            while len(self.steps.requests) > 5000:
                self.steps.requests.pop(next(iter(self.steps.requests)))
        else:
            started = time.perf_counter()
            try:
                out = self.steps.judge(method, params["payload"], meta)
            except Exception as e:  # noqa: BLE001 - a step Verfy cannot judge is blocked, as a tool call is
                out = {"verdict": "deny", "reasoning": f"Verfy could not judge this step ({type(e).__name__}), so it is blocked.", "reason_codes": ["guardian_error"]}
            if method in AUDIT_ONLY:
                out = {**out, "verdict": "allow"}
            extra = {k: v for k, v in out.items() if k not in ("verdict",)}
            extra["metadata"] = {"evaluator": "deterministic", "evaluator_version": f"verfy {self.version}".strip(),
                                 "evaluation_duration_ms": int((time.perf_counter() - started) * 1000)}
            result = self._result(params, out["verdict"], **extra)
        entry = self.steps.chains.append(session, method, params)
        result["chain_hash"] = entry["entry_hash"]
        return result

    def _mcp_call(self, params: dict, meta: dict) -> dict:
        """protocols/MCP/tools/call: the MCP request's name and arguments, judged as a toolCallRequest."""
        p = params.get("payload") or {}
        inner = p.get("params") if isinstance(p.get("params"), dict) else p
        name, args = inner.get("name"), inner.get("arguments")
        if not isinstance(name, str) or not name:
            raise AcsError(INVALID_PARAMS, "Invalid params: tools/call needs a tool name")
        payload = {"tool": {"name": name, "provider": str(p.get("server") or "mcp")},
                   "arguments": {str(k): {"value": v} for k, v in (args if isinstance(args, dict) else {}).items()}}
        return self._tool_call({**params, "payload": payload}, meta)

    def _hello(self, params: dict) -> dict:
        hello = params.get("payload") or {}
        versions = hello.get("acs_versions_supported")
        if not isinstance(versions, list) or not any(isinstance(v, str) and re.fullmatch(r"0\.1\.\d+", v) for v in versions):
            raise AcsError(UNSUPPORTED_VERSION, "UNSUPPORTED_VERSION: no common version", {"reason": "unsupported_version", "supported_versions": [ACS_VERSION]})
        return {
            "negotiated_version": ACS_VERSION,
            "methods_evaluated": list(EVALUATED),
            "selected_transport": "http",
            "signature_algorithms_supported": [ALGORITHM],
            "timeout_config": {"default_ms": TIMEOUT_MS},
            "skew_window_ms": self.skew_ms,
            "on_decision_failure": "deny",
            "approver_types_supported": ["human"] if self.ask_as in ("ask", "defer") else [],
            "policy_requires_provenance": False,
            "profiles_accepted": [x for x in (hello.get("profiles_supported") or []) if x in PROFILES],
        }

    def _tool_call(self, params: dict, meta: dict) -> dict:
        payload = params["payload"]
        tool = payload.get("tool")
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"] or not isinstance(payload.get("arguments"), dict):
            raise AcsError(INVALID_PARAMS, "Invalid params: toolCallRequest needs tool.name and arguments")
        agent = str(meta.get("agent_name") or meta["agent_id"])[:190]
        started = time.perf_counter()
        try:
            with self.lock:
                out = self.evaluate(payload, meta["session_id"], agent)
        except Exception as e:  # noqa: BLE001 - a Guardian that cannot judge blocks the step
            out = {"verdict": "deny", "reason": f"Verfy could not judge this call ({type(e).__name__}), so it is blocked.", "findings": [], "receipts": [], "error": True}
        ms = int((time.perf_counter() - started) * 1000)
        findings = [f for f in out.get("findings") or [] if f.get("verdict") != "allow"]
        rules = sorted({f["rule"] for f in findings if f.get("rule")})
        extra: dict[str, Any] = {
            "reasoning": out.get("reason") or ("No Verfy rule objects to this call." if out["verdict"] == "allow" else "Verfy rules object to this call."),
            "reason_codes": ["guardian_error"] if out.get("error") else rules,
            "policy_references": [{"policy_id": "verfy", "policy_name": "Verfy guard rules", "rule_id": r} for r in rules],
            "policy_data": {"verfy": {"receipts": out.get("receipts") or [], "findings": [{"rule": f.get("rule"), "verdict": f.get("verdict"), "message": f.get("message")} for f in findings]}},
            "metadata": {"evaluator": "deterministic", "evaluator_version": f"verfy {self.version}".strip(), "evaluation_duration_ms": ms},
        }
        verdict = out["verdict"]
        if verdict == "ask" and self.ask_as == "deny":
            verdict = "deny"
            extra["reason_codes"] = sorted({*extra["reason_codes"], "ask_unsupported"})
            extra["reasoning"] = "A person must approve this call, and this deployment cannot pause for one, so it is blocked. " + extra["reasoning"]
        if verdict == "ask" and self.ask_as == "defer":
            verdict = "defer"
            extra["defer_details"] = {"reason": "pending_dependency", "resolution_method": "human_approval",
                                      "resolution_timeout_ms": 300_000, "timeout_decision": "deny"}
            extra["reasoning"] = "A person must approve this call; it waits for them and is denied after five minutes. " + extra["reasoning"]
        if verdict == "ask":
            extra["ask_details"] = {"approver": {"type": "human", "id": "operator"}, "question": extra["reasoning"][:2000],
                                    "options": ["approve", "deny"], "timeout_seconds": 300, "timeout_disposition": "deny"}
        return self._result(params, verdict, **extra)

    def _ping(self, rid: Any, params: Any) -> dict:
        p = params if isinstance(params, dict) else {}
        payload = p.get("payload") if isinstance(p.get("payload"), dict) else {}
        request_id = p.get("request_id") if _uuid(p.get("request_id")) else str(uuid.uuid4())
        body = {"status": "ok", "server_timestamp": _now_iso()}
        if isinstance(payload.get("echo"), str):
            body["echo"] = payload["echo"]
        result = {"type": "final", "acs_version": ACS_VERSION, "request_id": request_id, "decision": "allow", "payload": body}
        env = {"jsonrpc": "2.0", "id": rid, "result": result}
        ctx = self._sign_ctx({"params": p})
        if ctx and isinstance(p.get("signature"), dict):
            try:
                if verify({"jsonrpc": "2.0", "id": rid, "method": "system/ping", "params": p}, ctx[0]):
                    return sign(env, *ctx)
            except Exception:  # noqa: BLE001 - a ping never fails on its signature
                pass
        return env

    def _error(self, rid: Any, code: int, message: str, ctx: tuple[bytes, str] | None, data: dict | None = None) -> dict:
        err: dict[str, Any] = {"code": code, "message": message}
        if data:
            err["data"] = data
        env = {"jsonrpc": "2.0", "id": rid, "error": err}
        return sign(env, *ctx) if ctx else env


# ---------------------------------------------------------------- Verfy's own judgement

def to_actions(payload: dict) -> dict | list[dict]:
    """An ACS toolCallRequest payload as the actions Verfy's hook checks."""
    from .hook import tool_action
    tool = payload["tool"]
    server = str(tool.get("provider") or "acs")
    args = {str(k): (v["value"] if isinstance(v, dict) and "value" in v else v) for k, v in (payload.get("arguments") or {}).items()}
    raw = payload.get("raw_command")
    if isinstance(raw, str) and raw.strip():
        # a shell-style command is checked as the command it is, whatever the tool is called
        return {"server": server, "tool": "Shell", "arguments": {"command": raw}}
    return tool_action(server, tool["name"], args)


def verfy_evaluate(payload: dict, session: str, agent: str, *, get_policy: Callable | None = None, record: Callable | None = None, home: Path | None = None) -> dict:
    """Judge one toolCallRequest with the machinery ``verfy hook`` uses, and write receipts as the hook does."""
    import functools

    from . import hook, hookenv
    from ._util import verfy_home
    seen: list[tuple[dict, dict, Any]] = []
    rec = record if record is not None else functools.partial(hookenv._hook_record, agent=f"acs:{agent}"[:200])

    def recording(**kw):
        receipt = rec(**kw)
        seen.append((kw["action"], kw["decision"], receipt))
        return receipt

    out = hook.run_pre_tool_use({"session_id": session, "acs": payload}, get_policy=get_policy or hookenv._hook_policy,
                                record=recording, home=home if home is not None else verfy_home(),
                                to_action=lambda p: to_actions(p["acs"]), agent=f"acs:{agent}"[:200])
    findings = [f for _, d, _r in seen for f in d.get("findings") or []]
    if out is None:
        verdict, reason = "allow", None
    else:
        hs = out["hookSpecificOutput"]
        verdict, reason = hs["permissionDecision"], hs["permissionDecisionReason"]
    receipts = [{"id": r["id"], "seq": r["seq"]} for _, _d, r in seen if isinstance(r, dict) and "id" in r]
    return {"verdict": verdict, "reason": reason, "findings": findings, "receipts": receipts}


# ---------------------------------------------------------------- HTTP

def serve(guardian: Guardian, host: str = "127.0.0.1", port: int = 8787, ready: Callable[[Any], None] | None = None) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        server_version = "verfy-acs"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet: decisions are in the receipts
            pass

        def _send(self, code: int, body: dict | None) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?")[0] not in ("/", "/acs"):
                self._send(404, None)
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self._send(413, None)
                return
            self._send(200, guardian.handle(self.rfile.read(n)))

        def do_GET(self) -> None:  # noqa: N802
            self._send(405, None)

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    if ready:
        ready(httpd)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


# ---------------------------------------------------------------- a client, for `verfy acs try` and tests

def request(method: str, payload: dict, *, session_id: str, key_id: str, secret: bytes, agent_id: str = "verfy-acs-try",
            request_id: str | None = None, timestamp: str | None = None, nonce: str | None = None) -> dict:
    rid = request_id or str(uuid.uuid4())
    env = {"jsonrpc": "2.0", "id": rid, "method": method,
           "params": {"acs_version": ACS_VERSION, "request_id": rid, "timestamp": timestamp or _now_iso(),
                      "nonce": nonce or secrets.token_hex(16),
                      "metadata": {"agent_id": agent_id, "session_id": session_id}, "payload": payload}}
    return sign(env, session_key(secret, session_id), key_id)


def post(url: str, env: dict, timeout: float = 10.0) -> dict:
    import urllib.request
    req = urllib.request.Request(url, data=json.dumps(env).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - a URL the person gave
        return json.loads(resp.read().decode("utf-8"))
