"""Verfy for Microsoft Agent Framework (0.47.0), the successor of AutoGen and Semantic Kernel.

::

    from agent_framework import Agent
    from verfy import Recorder
    from verfy.integrations.agent_framework import VerfyMiddleware

    agent = Agent(client=client, name="ops", tools=[...], middleware=[VerfyMiddleware(Recorder("ops-agent", policy=True))])

A function middleware: every function the agent calls goes through Verfy (the adapter contract in
``verfy.integrations``). Put middleware that repairs arguments before it, so Verfy checks what will run; Agent
Framework fails a call whose arguments change after it. A refused call does not run: by default the agent gets the
refusal as the function's error and goes on (``on_deny="error"``); with ``on_deny="fail"`` the run stops
(``MiddlewareFailure``). After a call, the result is a signed receipt and is read for text written as instructions.
"""

from __future__ import annotations

from typing import Any

from . import ActionDenied, ToolCalls
from ..recorder import Recorder

try:  # pragma: no cover - depends on what is installed
    from agent_framework import FunctionMiddleware as _Base
    from agent_framework import MiddlewareFailure
except ImportError:  # pragma: no cover
    _Base = object  # type: ignore[assignment,misc]
    MiddlewareFailure = RuntimeError  # type: ignore[assignment,misc]

__all__ = ["VerfyMiddleware"]


def _arguments(value: Any) -> Any:
    if value is None:
        return {}
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return dump()
    try:
        return dict(value)
    except (TypeError, ValueError):
        return {"input": value}


class VerfyMiddleware(_Base):  # type: ignore[misc,valid-type]
    """Function middleware that checks each call with Verfy before it runs and records it after."""

    def __init__(self, recorder: Recorder | None = None, *, system: str = "agent-framework", kinds: dict[str, str] | None = None,
                 kind: str = "other", guard: bool | None = None, record_result: bool = True, on_deny: str = "error"):
        if on_deny not in ("error", "fail"):
            raise ValueError("on_deny is 'error' or 'fail'")
        self.calls = ToolCalls(recorder, system=system, kinds=kinds, kind=kind, guard=guard, record_result=record_result)
        self.on_deny = on_deny

    async def process(self, context: Any, call_next: Any) -> None:
        name = str(getattr(getattr(context, "function", None), "name", None) or "function")
        cid = object()
        try:
            await self.calls.astart(cid, name, _arguments(getattr(context, "arguments", None)))
        except ActionDenied as e:
            if self.on_deny == "fail":
                raise MiddlewareFailure(str(e)) from e
            raise
        try:
            await call_next()
        except BaseException as e:
            self.calls.end(cid, name, False, e)
            raise
        self.calls.end(cid, name, True, getattr(context, "result", None))
        if self.calls.notice and isinstance(getattr(context, "result", None), str):
            context.result = f"{self.calls.notice}\n\n{context.result}"
