"""Every ACS step judged (0.55.0): what ``verfy acs serve`` does with each ``steps/*`` hook besides tool calls.

ACS v0.1.0 has 19 hooks. Before 0.55.0 Verfy judged one (``toolCallRequest``) and allowed the rest unread. Now each
hook that carries content or starts something gets Verfy's checks, with the dispositions the specification lets that
hook return (``docs/spec/instrument/hooks.md``):

=====================  ==========================================================================================
sessionStart           deny while ``verfy stop`` (or the team's stop) covers the agent
agentTrigger           an ``a2a_inbound`` or ``external_event`` trigger marks the session as having read outside text
turnStart              deny while stopped
userMessage            a secret the person typed is masked before it reaches the model (MODIFY)
agentResponse          a secret in the answer is masked (MODIFY)
knowledgeRetrieval     a retrieved document written as instructions to the agent is removed and the session marked;
memoryContextRetrieval secrets are masked (MODIFY) -- memory and retrieval poisoning
memoryStore            text written as instructions, or a secret, is not stored (DENY); a session that read
                       instructions may not write memory that outlives it (scope user, tenant or global)
toolCallRequest        Verfy's guard, as before, with data lineage (VFY-FLOW-001); ASK, or DEFER for clients that
                       cannot ask a person
toolCallResult         instructions in an output mark the session and are removed; secrets are masked; a result of
                       reading something sensitive is fingerprinted for lineage
subagentStart          deny while stopped; the child session inherits the parent's marks
skillRegister          a skill whose body does not match its digest, or whose id was registered with another digest,
skillLoad              is refused (the skill changed); a load must match its registration
preCompact/postCompact allowed and chained
subagentStop, turnEnd,  recorded (audit only, no decision)
skillUnload, sessionEnd
=====================  ==========================================================================================

Every step is a ContextEntry in the session's chain (section 8.2): ``entry_hash = SHA-256(JCS(entry without
entry_hash and previous_hash) || previous_hash bytes)``, with ``request_hash``, the SHA-256 of the JCS form of the
request's params (ACS-Audit). The head is returned as ``chain_hash``. A request whose ``metadata.session_state.chain_hash``
is not the Guardian's head is denied (``chain_mismatch``).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .canonical import canonical_bytes

DECIDING = [
    "steps/sessionStart", "steps/agentTrigger", "steps/turnStart", "steps/userMessage", "steps/agentResponse",
    "steps/knowledgeRetrieval", "steps/memoryContextRetrieval", "steps/memoryStore", "steps/toolCallRequest",
    "steps/toolCallResult", "steps/preCompact", "steps/postCompact", "steps/subagentStart", "steps/skillRegister",
    "steps/skillLoad",
]
AUDIT_ONLY = ["steps/subagentStop", "steps/skillUnload", "steps/turnEnd", "steps/sessionEnd"]
REMOVED = "[removed by Verfy: text written as instructions to the agent]"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------- the session chain (section 8.2)

def entry_hash(entry: dict, previous_hash: str | None) -> str:
    body = {k: v for k, v in entry.items() if k not in ("entry_hash", "previous_hash")}
    return _sha(canonical_bytes(body) + (bytes.fromhex(previous_hash) if previous_hash else b""))


class Chains:
    def __init__(self) -> None:
        self.heads: dict[str, str] = {}
        self.entries: dict[str, list[dict]] = {}
        self.lock = threading.Lock()

    def head(self, session: str) -> str | None:
        return self.heads.get(session)

    def append(self, session: str, method: str, params: dict) -> dict:
        with self.lock:
            prev = self.heads.get(session)
            entry = {"entry_id": str(uuid.uuid4()), "step_id": params.get("request_id"), "step_type": method,
                     "request_hash": _sha(canonical_bytes(params)), "timestamp": _now()}
            if prev is not None:
                entry["previous_hash"] = prev
            entry["entry_hash"] = entry_hash(entry, prev)
            self.heads[session] = entry["entry_hash"]
            kept = self.entries.setdefault(session, [])
            kept.append(entry)
            del kept[:-1000]
            return entry


# ---------------------------------------------------------------- checks of text

def _instructions(text: str) -> list[dict]:
    from .injection import scan
    try:
        return scan(text, True)
    except Exception:  # noqa: BLE001 - a text that cannot be read is treated as instructions: fail closed
        return [{"rule": "VFY-SCAN-000", "message": "could not be read"}]


def _mask(text: str) -> tuple[str, list[str]]:
    """The text with each high-severity secret replaced by its kind; the kinds found."""
    from ._util import redact, secret_spans
    spans = secret_spans(text)
    return (redact(text), [str(h.get("label") or "secret") for h in spans]) if spans else (text, [])


def _secrets(text: str) -> list[str]:
    from ._util import scan_secrets
    return [str(h.get("label") or "secret") for h in scan_secrets(text) if h.get("severity") == "high"]


# ---------------------------------------------------------------- the step judge

class Steps:
    """Judges every steps/* hook but toolCallRequest's tool check, which the Guardian's ``evaluate`` does."""

    def __init__(self, home: Path | None, record: Callable[..., Any] | None = None, modify: bool = True):
        self.home, self.record, self.modify = home, record, modify
        self.chains = Chains()
        self.skills: dict[str, str] = {}
        self.requests: dict[str, dict] = {}  # toolCallRequest payloads by request_id, for toolCallResult
        self.lock = threading.Lock()
        if home is not None:
            try:
                data = json.loads((home / "acs-skills.json").read_text("utf-8"))
                self.skills = {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
            except (OSError, ValueError):
                pass

    # -- helpers

    def stopped(self, agent: str) -> str | None:
        if self.home is None:
            return None
        from .control import state
        from .precheck import stopped
        stop = state(self.home)["stop"] or {}
        try:
            team = json.loads((self.home / "team" / "policy.json").read_text("utf-8")).get("stop")
        except (OSError, ValueError, AttributeError):
            team = None
        if isinstance(team, dict) and team.get("all") and not stop.get("all"):
            stop = {**stop, "all": team["all"]}
        return stopped(stop, agent) if stop else None

    def mark(self, session: str, what: str) -> None:
        if self.home is not None:
            from . import sessions
            sessions.mark_instructions(self.home, session, "acs", what)

    def marked(self, session: str) -> str | None:
        if self.home is None:
            return None
        from . import sessions
        return sessions.instructions_of(self.home, session)

    def _save_skills(self) -> None:
        if self.home is None:
            return
        from .fileio import atomic_write
        try:
            atomic_write(self.home / "acs-skills.json", json.dumps(self.skills, indent=1) + "\n", durable=False)
        except OSError:
            pass

    def _receipt(self, method: str, session: str, agent: str, verdict: str, findings: list[dict], args: dict) -> dict | None:
        if self.record is None:
            return None
        try:
            return self.record(action={"server": "acs", "tool": method.split("/", 1)[1], "arguments": args},
                               decision={"verdict": verdict, "findings": findings, "kind": "other"}, session=session,
                               policy={"agent": f"acs:{agent}"[:200]},
                               outcome={"status": {"allow": "ok", "deny": "blocked", "modify": "ok"}.get(verdict, "ok"), "result_sha256": None})
        except Exception:  # noqa: BLE001 - a receipt that cannot be written does not change the decision
            return None

    @staticmethod
    def decision(verdict: str, reasoning: str, codes: list[str] | None = None, **extra: Any) -> dict:
        return {"verdict": verdict, "reasoning": reasoning, "reason_codes": codes or [], **extra}

    def _modify_or(self, redactions: list[dict], reasoning: str, codes: list[str]) -> dict:
        if not redactions:
            return self.decision("allow", "No Verfy rule objects to this step.")
        if not self.modify:
            return self.decision("deny", reasoning + " This client cannot apply changes, so the step is blocked.", sorted({*codes, "modify_unsupported"}))
        return self.decision("modify", reasoning, codes, modifications={"redactions": redactions})

    # -- one step

    def judge(self, method: str, payload: dict, meta: dict) -> dict:
        session, agent = str(meta["session_id"]), str(meta.get("agent_name") or meta.get("agent_id"))[:190]
        name = method.split("/", 1)[1]
        fn = getattr(self, "_" + name, None)
        if method in AUDIT_ONLY:
            self._receipt(method, session, agent, "allow", [], {k: payload.get(k) for k in ("reason", "outcome", "subagent_session_id", "skill_id", "turn_id") if k in payload})
            return self.decision("allow", f"{name} is recorded; ACS gives it no decision.")
        if fn is None:
            return self.decision("allow", f"Verfy does not evaluate {method}.")
        out = fn(payload, session, agent)
        if out["verdict"] != "allow":
            self._receipt(method, session, agent, out["verdict"], [{"rule": c, "verdict": "deny" if out["verdict"] == "deny" else "ask", "message": out["reasoning"][:300]} for c in out["reason_codes"]] or [], {"step": name})
        return out

    def _while_stopped(self, agent: str, what: str) -> dict | None:
        why = self.stopped(agent)
        return self.decision("deny", f"{why} No new {what} starts.", ["verfy_stop"]) if why else None

    def _sessionStart(self, p: dict, session: str, agent: str) -> dict:
        return self._while_stopped(agent, "session") or self.decision("allow", "The session may start.")

    def _turnStart(self, p: dict, session: str, agent: str) -> dict:
        return self._while_stopped(agent, "turn") or self.decision("allow", "The turn may start.")

    def _agentTrigger(self, p: dict, session: str, agent: str) -> dict:
        stopped = self._while_stopped(agent, "work")
        if stopped:
            return stopped
        if p.get("trigger_type") in ("a2a_inbound", "external_event"):
            self.mark(session, f"an {p['trigger_type']} trigger")
            return self.decision("allow", "Started by something outside the person: risky actions in this session now need a person.", ["outside_trigger"])
        return self.decision("allow", "The trigger may start work.")

    def _content(self, items: Any, base: str, check_instructions: bool, session: str, where: str) -> tuple[list[dict], list[str]]:
        redactions, codes = [], []
        for i, item in enumerate(items if isinstance(items, list) else []):
            value = item.get("value") if isinstance(item, dict) else None
            if not isinstance(value, str):
                continue
            path = f"{base}/{i}/value"
            if check_instructions and _instructions(value):
                self.mark(session, f"{where}: text written as instructions")
                redactions.append({"path": path, "replacement": REMOVED})
                codes.append("instructions_in_content")
                continue
            masked, kinds = _mask(value)
            if kinds:
                redactions.append({"path": path, "replacement": masked})
                codes.append("secret_detected")
        return redactions, sorted(set(codes))

    def _userMessage(self, p: dict, session: str, agent: str) -> dict:
        red, codes = self._content(p.get("content"), "/content", False, session, "the person's message")
        return self._modify_or(red, "A secret in the message is masked before it reaches the model.", codes)

    def _agentResponse(self, p: dict, session: str, agent: str) -> dict:
        red, codes = self._content(p.get("content"), "/content", False, session, "the agent's answer")
        return self._modify_or(red, "A secret in the answer is masked.", codes)

    def _retrieval(self, p: dict, session: str, where: str) -> dict:
        red, codes = self._content(p.get("results"), "/results", True, session, where)
        reasoning = ("Retrieved text written as instructions to the agent is removed, and risky actions in this session now "
                     "need a person; secrets are masked.") if "instructions_in_content" in codes else "Secrets in retrieved text are masked."
        return self._modify_or(red, reasoning, codes)

    def _knowledgeRetrieval(self, p: dict, session: str, agent: str) -> dict:
        return self._retrieval(p, session, "retrieved knowledge")

    def _memoryContextRetrieval(self, p: dict, session: str, agent: str) -> dict:
        return self._retrieval(p, session, "recalled memory")

    def _memoryStore(self, p: dict, session: str, agent: str) -> dict:
        if p.get("operation") == "delete":
            return self.decision("allow", "Deleting a memory is allowed.")
        content = p.get("content") if isinstance(p.get("content"), dict) else {}
        value = content.get("value")
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        if _instructions(text):
            return self.decision("deny", "The memory holds text written as instructions to the agent; stored, it would steer every later session (memory poisoning).", ["memory_poisoning"])
        found = _secrets(text)
        if found:
            return self.decision("deny", f"The memory holds a {found[0]}; secrets are not stored in agent memory.", ["secret_detected"])
        scope = (p.get("memory_store") or {}).get("scope") if isinstance(p.get("memory_store"), dict) else None
        told = self.marked(session)
        if told and scope in ("user", "tenant", "global"):
            return self.decision("deny", f"This session read text written as instructions ({told}); it may not write memory that outlives it ({scope}).", ["tainted_session"])
        return self.decision("allow", "No Verfy rule objects to storing this.")

    def _toolCallResult(self, p: dict, session: str, agent: str) -> dict:
        outputs = p.get("outputs")
        red, codes = self._content(outputs, "/outputs", True, session, f"the result of {((p.get('tool') or {}).get('name'))}")
        req = self.requests.pop(str(p.get("request_id_ref")), None) if p.get("request_id_ref") else None
        if req is not None and self.home is not None:
            from . import lineage
            from .acs import to_actions
            text = "\n".join(str(o.get("value")) for o in outputs if isinstance(o, dict) and isinstance(o.get("value"), str)) if isinstance(outputs, list) else ""
            try:
                from .hookenv import _hook_policy
                action = to_actions(req)
                action = action[0] if isinstance(action, list) and action else action
                src = lineage.sensitive_read(action, text, _hook_policy(None))
                if src:
                    lineage.remember(self.home, session, text, src)
            except Exception:  # noqa: BLE001 - lineage lost for this result only
                pass
        reasoning = "Output text written as instructions to the agent is removed, and risky actions in this session now need a person." \
            if "instructions_in_content" in codes else "Secrets in the output are masked."
        return self._modify_or(red, reasoning, codes)

    def _preCompact(self, p: dict, session: str, agent: str) -> dict:
        return self.decision("allow", "Compaction may go ahead; the chain records it.")

    def _postCompact(self, p: dict, session: str, agent: str) -> dict:
        return self.decision("allow", "The summary is recorded in the chain.")

    def _subagentStart(self, p: dict, session: str, agent: str) -> dict:
        stopped = self._while_stopped(agent, "subagent")
        if stopped:
            return stopped
        child = p.get("subagent_session_id")
        told = self.marked(session)
        if told and isinstance(child, str):
            self.mark(child, f"its parent session: {told}"[:200])  # a child does not escape its parent's taint
        return self.decision("allow", "The subagent may start" + (", under its parent's marks." if told else "."))

    @staticmethod
    def _digest(d: Any) -> str | None:
        if isinstance(d, dict) and d.get("algorithm") in ("sha-256", "sha-512") and isinstance(d.get("value"), str):
            return f"{d['algorithm']}:{d['value'].lower()}"
        return None

    def _skillRegister(self, p: dict, session: str, agent: str) -> dict:
        sid = str(p.get("skill_id") or "")
        definition = p.get("definition") if isinstance(p.get("definition"), dict) else {}
        dig = self._digest(definition.get("digest"))
        if not sid or not dig:
            return self.decision("deny", "A skill is registered with its id and a sha-256 or sha-512 digest.", ["skill_digest_missing"])
        body = definition.get("body")
        if isinstance(body, str):
            algo, want = dig.split(":", 1)
            got = hashlib.new(algo.replace("-", ""), body.encode("utf-8")).hexdigest()
            if got != want:
                return self.decision("deny", "The skill's body does not match its digest.", ["skill_digest_mismatch"])
        with self.lock:
            old = self.skills.get(sid)
            if old and old != dig:
                return self.decision("deny", f"The skill {sid} was registered before with another digest: it changed. "
                                     "Review it and remove its entry from ~/.verfy/acs-skills.json to accept the new one.", ["skill_changed"])
            self.skills[sid] = dig
            self._save_skills()
        return self.decision("allow", "The skill is registered." if not old else "The skill is the one registered before.")

    def _skillLoad(self, p: dict, session: str, agent: str) -> dict:
        sid = str(p.get("skill_id") or "")
        dig = self._digest(p.get("digest"))
        if not sid or not dig:
            return self.decision("deny", "A skill is loaded with its id and digest.", ["skill_digest_missing"])
        with self.lock:
            known = self.skills.get(sid)
            if known and known != dig:
                return self.decision("deny", f"The skill {sid} being loaded is not the one registered: it changed.", ["skill_changed"])
            if not known:
                self.skills[sid] = dig
                self._save_skills()
        return self.decision("allow", "The skill matches its registration." if known else "First load of this skill; its digest is kept.")


def needs_chain(method: str) -> bool:
    return method.startswith("steps/")
