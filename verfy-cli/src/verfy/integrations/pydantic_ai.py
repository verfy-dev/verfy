"""Verfy for PydanticAI (``pydantic-ai`` 2.x), 0.58.0: a toolset that checks every tool call before it runs.
::
    from pydantic_ai import Agent
    from pydantic_ai.toolsets import FunctionToolset
    from verfy import Recorder
    from verfy.integrations.pydantic_ai import VerfyToolset
    tools = VerfyToolset(FunctionToolset(tools=[search, refund]), recorder=Recorder("billing", policy=True), kinds={"refund": "payment"})
    agent = Agent("openai:gpt-5", toolsets=[tools])

It wraps any toolset (function tools, an MCP server, several combined). Before each call the recorder's rules and policy
decide (the adapter contract in ``verfy.integrations``); a refused call does not run and raises ``verfy.ActionDenied``,
which ends the run with Verfy's reason. A check that fails refuses too. After the call its result becomes a signed
receipt and is read for text written as instructions; a tool error is recorded and raised again.
"""

from __future__ import annotations

import dataclasses
import uuid
from typing import Any

from . import ToolCalls
from ..recorder import Recorder

try:  # pragma: no cover - depends on what is installed
    try:
        from pydantic_ai.toolsets import WrapperToolset as _Base
    except ImportError:
        from pydantic_ai import WrapperToolset as _Base  # type: ignore[no-redef]
    _HAVE = True
except ImportError:  # pragma: no cover
    _HAVE = False

    @dataclasses.dataclass
    class _Base:  # type: ignore[no-redef]
        wrapped: Any

        async def call_tool(self, name: str, tool_args: dict[str, Any], ctx: Any, tool: Any) -> Any:
            return await self.wrapped.call_tool(name, tool_args, ctx, tool)

__all__ = ["VerfyToolset"]


@dataclasses.dataclass
class VerfyToolset(_Base):  # type: ignore[misc,valid-type]
    """``VerfyToolset(toolset, recorder=..., kinds=...)``: the wrapped toolset's calls, each checked and recorded."""

    recorder: Recorder | None = None
    kinds: dict[str, str] | None = None
    kind: str = "other"
    guard: bool | None = None
    record_result: bool = True

    def __post_init__(self) -> None:
        parent = getattr(super(), "__post_init__", None)
        if callable(parent):
            parent()
        self._calls = ToolCalls(self.recorder, system="pydantic-ai", kinds=self.kinds, kind=self.kind, guard=self.guard,
                                record_result=self.record_result)

    async def call_tool(self, name: str, tool_args: dict[str, Any], ctx: Any, tool: Any) -> Any:
        cid = getattr(ctx, "tool_call_id", None) or uuid.uuid4().hex
        await self._calls.astart(cid, name, dict(tool_args or {}))  # ActionDenied goes up: the tool does not run
        try:
            value = await super().call_tool(name, tool_args, ctx, tool)
        except Exception as e:
            self._calls.end(cid, name, False, e)
            raise
        self._calls.end(cid, name, True, value)
        return value
