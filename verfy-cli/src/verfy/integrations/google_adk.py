"""Verfy for Google's Agent Development Kit (ADK, ``google-adk`` 2.x), 0.58.0.

As a plugin, for every agent an app runs:
::
    from google.adk.apps import App
    from verfy import Recorder
    from verfy.integrations.google_adk import VerfyAdkPlugin
    app = App(name="support", root_agent=agent, plugins=[VerfyAdkPlugin(Recorder("support-agent", policy=True))])

or on one agent, with its own callbacks: ``LlmAgent(..., **verfy_callbacks(recorder))``.

Before each tool call the recorder's rules and policy decide (the adapter contract in ``verfy.integrations``). A refused
call does not run: the callback answers with ``{"error": "verfy stopped ..."}``, which ADK hands the model instead of the
tool's result, and a blocked receipt is written. A check that fails refuses too. After the call its result becomes a
signed receipt and is read for text written as instructions; a tool error is recorded as an error and passed on.
"""

from __future__ import annotations

from typing import Any

from . import ToolCalls
from ..recorder import ActionDenied, Recorder

try:  # pragma: no cover - depends on what is installed
    from google.adk.plugins.base_plugin import BasePlugin as _Base
except ImportError:  # pragma: no cover
    _Base = object  # type: ignore[assignment,misc]

__all__ = ["VerfyAdkPlugin", "verfy_callbacks"]


def _call_id(tool: Any, tool_context: Any) -> Any:
    """ADK gives each function call an id on its context; the context object itself otherwise (one per call)."""
    for attr in ("function_call_id", "call_id"):
        v = getattr(tool_context, attr, None)
        if isinstance(v, str) and v:
            return v
    return (getattr(tool, "name", "tool"), id(tool_context))


def _name(tool: Any) -> str:
    return str(getattr(tool, "name", None) or type(tool).__name__)


class _Calls:
    def __init__(self, recorder: Recorder | None, kinds: dict[str, str] | None, kind: str, guard: bool | None, record_result: bool):
        self.calls = ToolCalls(recorder, system="google-adk", kinds=kinds, kind=kind, guard=guard, record_result=record_result)

    async def before(self, tool: Any, args: Any, tool_context: Any) -> dict | None:
        try:
            await self.calls.astart(_call_id(tool, tool_context), _name(tool), dict(args or {}))
        except ActionDenied as e:
            return {"error": str(e)}  # ADK skips the tool and gives the model this instead
        return None

    def after(self, tool: Any, args: Any, tool_context: Any, result: Any) -> None:
        self.calls.end(_call_id(tool, tool_context), _name(tool), True, result)

    def error(self, tool: Any, args: Any, tool_context: Any, error: BaseException) -> None:
        self.calls.end(_call_id(tool, tool_context), _name(tool), False, error)


class VerfyAdkPlugin(_Base):  # type: ignore[misc,valid-type]
    """An ADK plugin: every tool call of every agent in the app, checked before it runs and recorded after."""

    def __init__(self, recorder: Recorder | None = None, *, kinds: dict[str, str] | None = None, kind: str = "other",
                 guard: bool | None = None, record_result: bool = True, name: str = "verfy"):
        if _Base is not object:
            super().__init__(name=name)
        self._v = _Calls(recorder, kinds, kind, guard, record_result)

    async def before_tool_callback(self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        return await self._v.before(tool, tool_args, tool_context)

    async def after_tool_callback(self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, result: Any) -> dict[str, Any] | None:
        self._v.after(tool, tool_args, tool_context, result)
        return None

    async def on_tool_error_callback(self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, error: Exception) -> dict[str, Any] | None:
        self._v.error(tool, tool_args, tool_context, error)
        return None  # the error goes on as ADK would handle it


def verfy_callbacks(recorder: Recorder | None = None, *, kinds: dict[str, str] | None = None, kind: str = "other",
                    guard: bool | None = None, record_result: bool = True) -> dict[str, Any]:
    """``before_tool_callback``, ``after_tool_callback`` and ``on_tool_error_callback`` for one ``LlmAgent``."""
    v = _Calls(recorder, kinds, kind, guard, record_result)

    async def before_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        return await v.before(tool, args, tool_context)

    async def after_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any, tool_response: Any) -> dict[str, Any] | None:
        v.after(tool, args, tool_context, tool_response)
        return None

    async def on_tool_error_callback(tool: Any, args: dict[str, Any], tool_context: Any, error: Exception) -> dict[str, Any] | None:
        v.error(tool, args, tool_context, error)
        return None

    return {"before_tool_callback": before_tool_callback, "after_tool_callback": after_tool_callback,
            "on_tool_error_callback": on_tool_error_callback}
