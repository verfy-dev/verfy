"""Verfy for LlamaIndex agents (0.47.0).

::

    from llama_index.core.agent.workflow import FunctionAgent
    from verfy import Recorder
    from verfy.integrations.llamaindex import guard_tools

    tools = guard_tools([search_tool, shell_tool], Recorder("research-agent", policy=True))
    agent = FunctionAgent(tools=tools, llm=llm)

Each tool the agent gets is wrapped: before it runs, the recorder's rules and policy decide (the adapter contract in
``verfy.integrations``); a refused call does not run, and the agent gets a tool error that says why. After it runs,
its result is a signed receipt and is read for text written as instructions to the agent.
"""

from __future__ import annotations

import asyncio
from typing import Any, Iterable

from . import ActionDenied, ToolCalls
from ..recorder import Recorder

try:  # pragma: no cover - depends on what is installed
    from llama_index.core.tools import AsyncBaseTool as _Base
    from llama_index.core.tools import ToolOutput
except ImportError:  # pragma: no cover
    _Base = object  # type: ignore[assignment,misc]
    ToolOutput = None  # type: ignore[assignment,misc]

__all__ = ["VerfyTool", "guard_tools"]


def _input(args: tuple, kwargs: dict) -> dict:
    if kwargs:
        return dict(kwargs)
    if len(args) == 1:
        return args[0] if isinstance(args[0], dict) else {"input": args[0]}
    return {"args": list(args)}


class VerfyTool(_Base):  # type: ignore[misc,valid-type]
    """A LlamaIndex tool that goes through Verfy before and after the tool it wraps."""

    def __init__(self, tool: Any, calls: ToolCalls):
        if _Base is object:
            raise ImportError("llama-index-core is not installed")
        self._tool = tool
        self._calls = calls

    @property
    def metadata(self) -> Any:
        return self._tool.metadata

    def _name(self) -> str:
        return str(getattr(self._tool.metadata, "name", None) or "tool")

    def _refused(self, name: str, data: dict, error: ActionDenied) -> Any:
        return ToolOutput(tool_name=name, content=f"Verfy blocked this call: {error}", raw_input=data, raw_output=None, is_error=True)

    def _after(self, cid: object, name: str, out: Any) -> Any:
        self._calls.end(cid, name, not bool(getattr(out, "is_error", False)), getattr(out, "raw_output", out))
        if self._calls.notice:
            return ToolOutput(tool_name=name, content=f"{self._calls.notice}\n\n{getattr(out, 'content', out)}",
                              raw_input=getattr(out, "raw_input", {}), raw_output=getattr(out, "raw_output", None),
                              is_error=bool(getattr(out, "is_error", False)))
        return out

    def call(self, *args: Any, **kwargs: Any) -> Any:
        name, data, cid = self._name(), _input(args, kwargs), object()
        try:
            self._calls.start(cid, name, data)
        except ActionDenied as e:
            return self._refused(name, data, e)
        try:
            out = self._tool.call(*args, **kwargs) if hasattr(self._tool, "call") else self._tool(*args, **kwargs)
        except BaseException as e:
            self._calls.end(cid, name, False, e)
            raise
        return self._after(cid, name, out)

    async def acall(self, *args: Any, **kwargs: Any) -> Any:
        name, data, cid = self._name(), _input(args, kwargs), object()
        try:
            await self._calls.astart(cid, name, data)
        except ActionDenied as e:
            return self._refused(name, data, e)
        try:
            if hasattr(self._tool, "acall"):
                out = await self._tool.acall(*args, **kwargs)
            else:
                out = await asyncio.to_thread(self._tool, *args, **kwargs)
        except BaseException as e:
            self._calls.end(cid, name, False, e)
            raise
        return self._after(cid, name, out)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.call(*args, **kwargs)


def guard_tools(tools: Iterable[Any], recorder: Recorder | None = None, *, system: str = "llamaindex", kinds: dict[str, str] | None = None,
                kind: str = "other", guard: bool | None = None, record_result: bool = True) -> list[VerfyTool]:
    """The tools, each going through Verfy. Give the result to the agent in place of the tools."""
    calls = ToolCalls(recorder, system=system, kinds=kinds, kind=kind, guard=guard, record_result=record_result)
    return [VerfyTool(t, calls) for t in tools]
