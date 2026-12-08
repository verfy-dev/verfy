"""Verfy for agent frameworks: one adapter contract, a thin adapter per framework, nothing to change in the tools.

- ``verfy.integrations.langchain.VerfyCallbackHandler``: LangChain and LangGraph (callbacks).
- ``verfy.integrations.openai_agents.VerfyRunHooks``: the OpenAI Agents SDK (run hooks).
- ``verfy.integrations.crewai.VerfyCrewHooks``: CrewAI (tool-call hooks).
- ``verfy.integrations.llamaindex.guard_tools``: LlamaIndex (0.47.0; wraps the tools an agent gets).
- ``verfy.integrations.agent_framework.VerfyMiddleware``: Microsoft Agent Framework (0.47.0; function middleware).
- ``verfy.integrations.autogen.guard_tools``: AutoGen 0.4 and later (0.47.0; wraps the tools, for existing projects).
- ``verfy.integrations.semantic_kernel.VerfyFilter``: Semantic Kernel (0.47.0; function invocation filter).
- ``verfy.integrations.google_adk.VerfyAdkPlugin``: Google's Agent Development Kit (0.58.0; a plugin, or
  ``verfy_callbacks`` on one agent).
- ``verfy.integrations.pydantic_ai.VerfyToolset``: PydanticAI (0.58.0; a toolset that wraps any other).
- ``verfy.integrations.conformance``: the kit that checks an adapter keeps this contract (``verfy adapter check``).

Every adapter goes through ``ToolCalls`` (the adapter contract, also exported as ``AdapterContract``), so a tool call
in any framework gets the same treatment:

1. Before the tool runs, the recorder's rules and, with ``Recorder(policy=True)``, the same policy engine as the hooks
   (shell commands, files, URLs, secrets, SQL, messages, payments) decide. A deny raises ``verfy.ActionDenied`` and the
   tool does not run; an ask goes to the recorder's ``on_ask`` (a function, your team, or a refusal).
2. A check that fails for any reason (a bug, a policy that cannot be read) is a deny (VFY-ADAPT-001): a call Verfy
   could not check does not run.
3. After the tool, the result becomes a signed receipt (its hash, or its text with ``include_args``), linked to the
   decision before it. The result is read for text written as instructions to the agent; when it has some, the
   recorder is marked and the policy's risky actions need a person from then on (VFY-SESSION-002), as in a hooked
   agent's session.
4. Calls are kept apart by the framework's call id, so parallel and async calls do not mix; asking a person waits in a
   worker thread, not on the event loop.

The frameworks themselves are not dependencies of Verfy; each module imports its framework only when it is installed.
"""

from __future__ import annotations

import asyncio
from typing import Any

from ..recorder import ActionDenied, Recorder, _error_value, _safe_write, default_recorder, jsonable

__all__ = ["ToolCalls", "AdapterContract", "ActionDenied"]


def _text_of(value: Any) -> str:
    """The text in a tool's result, for reading it for instructions."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    for attr in ("content", "text", "value", "raw_output"):
        inner = getattr(value, attr, None)
        if isinstance(inner, str):
            return inner
    try:
        import json
        return json.dumps(jsonable(value, strict=False), ensure_ascii=False)[:262144]
    except Exception:  # noqa: BLE001
        return str(value)[:262144]


class ToolCalls:
    """The adapter contract every framework adapter uses: open calls by id, guarding, reading results, receipts."""

    def __init__(self, recorder: Recorder | None, *, system: str, kinds: dict[str, str] | None, kind: str, guard: bool | None,
                 record_result: bool, read_results: bool = True):
        import threading
        self.recorder = recorder
        self.system = system
        self.kinds = dict(kinds or {})
        self.kind = kind
        self.guard = guard
        self.record_result = record_result
        self.read_results = read_results
        self._open: dict[Any, tuple[str, Any, dict | None]] = {}
        self._stopped: set[Any] = set()
        self._lock = threading.Lock()
        self.notice: str | None = None  # the last result's notice, when it held instructions

    @property
    def rec(self) -> Recorder:
        return self.recorder or default_recorder()

    def kind_of(self, name: str) -> str:
        return self.kinds.get(name, self.kind)

    def guarding(self) -> bool:
        return self.rec.guards() if self.guard is None else bool(self.guard)

    def start(self, call_id: Any, name: str, args: Any) -> dict | None:
        """Check the rules and the policy (raising ActionDenied, which the framework passes up) and remember the call."""
        rec = self.rec
        decision = None
        try:
            args = jsonable(args if args is not None else {}, strict=False)
            if self.guarding():
                decision = rec._guard(name, system=self.system, kind=self.kind_of(name), args=args, session=None)
        except ActionDenied:
            with self._lock:
                self._stopped.add(call_id)
            raise
        except Exception as e:  # noqa: BLE001 - fail closed: a call that could not be checked does not run
            with self._lock:
                self._stopped.add(call_id)
            findings = [{"rule": "VFY-ADAPT-001", "verdict": "deny", "message": f"Verfy could not check {name} ({type(e).__name__}), so it did not run."}]
            try:
                rec._refuse(name, system=self.system, kind=self.kind_of(name), args={}, session=None, verdict="deny", findings=findings,
                            status="blocked", why=findings[0]["message"])
            except ActionDenied:
                raise
            raise ActionDenied(findings[0]["message"], verdict="deny", findings=findings, receipt=None) from e
        with self._lock:
            self._open[call_id] = (name, args, decision)
        return decision

    async def astart(self, call_id: Any, name: str, args: Any) -> dict | None:
        """``start`` for async frameworks: asking a person waits in a worker thread, not on the event loop."""
        return await asyncio.to_thread(self.start, call_id, name, args)

    def drop(self, call_id: Any) -> None:
        """Forget a call that never ran, without a receipt."""
        with self._lock:
            self._open.pop(call_id, None)
            self._stopped.discard(call_id)

    def end(self, call_id: Any, name: str | None, ok: bool, value: Any) -> dict | None:
        """Write the receipt for a call that ran; read its result for instructions. Returns the receipt."""
        with self._lock:
            if call_id in self._stopped:  # already recorded as blocked or declined
                self._stopped.discard(call_id)
                return None
            opened = self._open.pop(call_id, None)
        tool, args, decision = opened if opened else (name or "tool", {}, None)
        self.notice = None
        if ok and self.read_results and value is not None:
            self._read(tool, value)
        if ok:
            result = jsonable(value, strict=False) if self.record_result and value is not None else None
            return _safe_write(self.rec, tool, system=self.system, kind=self.kind_of(tool), args=args, status="ok", result=result,
                               session=None, decision=decision)
        return _safe_write(self.rec, tool, system=self.system, kind=self.kind_of(tool), args=args, status="error",
                           result=_error_value(value) if isinstance(value, BaseException) else {"error": str(value)[:2000]},
                           session=None, raising=False, decision=decision)

    def _read(self, tool: str, value: Any) -> None:
        from .. import injection
        try:
            found = injection.scan(_text_of(value), outside=True)
        except Exception:  # noqa: BLE001 - reading for instructions never stops a result
            return
        if found:
            self.rec.mark_instructions(f"the result of {tool}")
            self.notice = injection.notice(tool, found, True, until="this Recorder is made again")


AdapterContract = ToolCalls
