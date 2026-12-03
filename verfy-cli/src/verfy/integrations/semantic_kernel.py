"""Verfy for Semantic Kernel (0.47.0). Microsoft's successor to Semantic Kernel is Agent Framework
(``verfy.integrations.agent_framework``); this filter is for the projects on Semantic Kernel, and keeps the same
receipts and policy when they move.

::

    from semantic_kernel import Kernel
    from verfy import Recorder
    from verfy.integrations.semantic_kernel import guard_kernel

    kernel = Kernel()
    guard_kernel(kernel, Recorder("planner", policy=True))

A function invocation filter: every kernel function goes through Verfy (the adapter contract in
``verfy.integrations``), also when the model calls it through automatic function calling. A refused call does not run
and raises ``verfy.ActionDenied``. After a call, the result is a signed receipt and is read for text written as
instructions to the agent.
"""

from __future__ import annotations

from typing import Any

from . import ToolCalls
from ..recorder import Recorder

__all__ = ["VerfyFilter", "guard_kernel"]


class VerfyFilter:
    """The filter: ``kernel.add_filter("function_invocation", VerfyFilter(...).filter)``, or ``guard_kernel``."""

    def __init__(self, recorder: Recorder | None = None, *, system: str = "semantic-kernel", kinds: dict[str, str] | None = None,
                 kind: str = "other", guard: bool | None = None, record_result: bool = True):
        self.calls = ToolCalls(recorder, system=system, kinds=kinds, kind=kind, guard=guard, record_result=record_result)

    async def filter(self, context: Any, next: Any) -> None:  # noqa: A002 - Semantic Kernel passes it by this name
        fn = getattr(context, "function", None)
        plugin, base = getattr(fn, "plugin_name", None), str(getattr(fn, "name", None) or "function")
        name = f"{plugin}-{base}" if plugin else base
        try:
            args = {str(k): v for k, v in dict(getattr(context, "arguments", None) or {}).items()}
        except (TypeError, ValueError):
            args = {}
        cid = object()
        await self.calls.astart(cid, name, args)
        try:
            await next(context)
        except BaseException as e:
            self.calls.end(cid, name, False, e)
            raise
        result = getattr(context, "result", None)
        value = getattr(result, "value", result)
        self.calls.end(cid, name, True, value)
        if self.calls.notice and isinstance(value, str) and result is not None:
            try:
                result.value = f"{self.calls.notice}\n\n{value}"
            except (AttributeError, TypeError, ValueError):
                pass


def guard_kernel(kernel: Any, recorder: Recorder | None = None, **kw: Any) -> VerfyFilter:
    """Add Verfy's filter to ``kernel`` and return it."""
    f = VerfyFilter(recorder, **kw)

    async def verfy_filter(context: Any, next: Any) -> None:  # noqa: A002 - Semantic Kernel passes it by this name
        await f.filter(context, next)

    kernel.add_filter("function_invocation", verfy_filter)
    return f
