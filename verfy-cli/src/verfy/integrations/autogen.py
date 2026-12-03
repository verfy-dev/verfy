"""Verfy for AutoGen 0.4 and later (0.47.0). AutoGen is in maintenance; for new projects Microsoft recommends Agent
Framework (``verfy.integrations.agent_framework``). This adapter is for the projects that still run AutoGen.

::

    from autogen_agentchat.agents import AssistantAgent
    from verfy import Recorder
    from verfy.integrations.autogen import guard_tools

    agent = AssistantAgent("ops", model_client=client, tools=guard_tools([shell_tool, fetch_tool], Recorder("ops", policy=True)))

Each tool is wrapped: before it runs, Verfy decides (the adapter contract in ``verfy.integrations``); a refused call
raises ``verfy.ActionDenied``, which AutoGen gives the model as the tool's error, and the tool does not run. After it
runs, its result is a signed receipt and is read for text written as instructions to the agent.
"""

from __future__ import annotations

import inspect
from typing import Any, Iterable, Mapping

from . import ToolCalls
from ..recorder import Recorder

try:  # pragma: no cover - depends on what is installed
    from autogen_core.tools import BaseTool as _Base
except ImportError:  # pragma: no cover
    _Base = object  # type: ignore[assignment,misc]

__all__ = ["VerfyTool", "guard_tools"]


class VerfyTool(_Base):  # type: ignore[misc,valid-type]
    """An AutoGen tool that goes through Verfy before and after the tool it wraps."""

    def __init__(self, tool: Any, calls: ToolCalls):
        if _Base is object:
            raise ImportError("autogen-core is not installed")
        super().__init__(tool.args_type(), tool.return_type(), tool.name, tool.description, strict=bool(getattr(tool, "_strict", False)))
        self._tool = tool
        self._calls = calls
        self._call_id = "call_id" in inspect.signature(tool.run_json).parameters

    @property
    def schema(self) -> Any:
        return self._tool.schema

    async def run(self, args: Any, cancellation_token: Any) -> Any:
        return await self._tool.run(args, cancellation_token)

    async def run_json(self, args: Mapping[str, Any], cancellation_token: Any, call_id: str | None = None) -> Any:
        name, cid = self._tool.name, call_id or object()
        await self._calls.astart(cid, name, dict(args))
        try:
            if self._call_id:
                out = await self._tool.run_json(args, cancellation_token, call_id=call_id)
            else:
                out = await self._tool.run_json(args, cancellation_token)
        except BaseException as e:
            self._calls.end(cid, name, False, e)
            raise
        self._calls.end(cid, name, True, out)
        if self._calls.notice and isinstance(out, str):
            return f"{self._calls.notice}\n\n{out}"
        return out

    def return_value_as_string(self, value: Any) -> str:
        return self._tool.return_value_as_string(value)


def guard_tools(tools: Iterable[Any], recorder: Recorder | None = None, *, system: str = "autogen", kinds: dict[str, str] | None = None,
                kind: str = "other", guard: bool | None = None, record_result: bool = True) -> list[VerfyTool]:
    """The tools, each going through Verfy. Give the result to the agent in place of the tools."""
    calls = ToolCalls(recorder, system=system, kinds=kinds, kind=kind, guard=guard, record_result=record_result)
    return [VerfyTool(t, calls) for t in tools]
