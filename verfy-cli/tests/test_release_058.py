"""0.58.0: key rotation, both kinds of DLP error measured, one meaning for each decision on every surface, and the
Google ADK and PydanticAI adapters."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import dlpmutate, hook, keyrotate  # noqa: E402
from verfy.receipts import Key, read_ledger  # noqa: E402


class KeyRotation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)})
        self.env.start()
        from verfy.cli import main
        self.main = main
        Key.generate().save(self.home / "key.json")
        with redirect_stdout(io.StringIO()):
            main(["record", "one"])
            main(["record", "two"])

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_rotate_and_verify(self):
        old = Key.load(self.home / "key.json")
        out = keyrotate.rotate(self.home, "scheduled")
        new = Key.load(self.home / "key.json")
        self.assertNotEqual(old.kid, new.kid)
        self.assertEqual(old.salt, new.salt)  # hashes stay comparable
        st = json.loads(Path(out["statement"]).read_text("utf-8"))
        self.assertEqual(keyrotate.verify_rotation(st, Path(out["old_ledger"]), self.home / "ledger.jsonl"), [])
        self.assertEqual(read_ledger(self.home / "ledger.jsonl")[0]["action"]["tool"], "key_rotate")
        self.assertNotIn("secret", json.loads(next((self.home / "keys").glob("*.public.json")).read_text("utf-8")))
        # each ledger still verifies with its own key
        with redirect_stdout(io.StringIO()) as o:
            self.assertEqual(self.main(["verify", "--ledger", out["old_ledger"], "--pub", str(next((self.home / "keys").glob("*.public.json")))]), 0)
        self.assertIn(old.kid, o.getvalue())

    def test_tampering_is_found(self):
        stolen = Key.load(self.home / "key.json")  # a copy of the old key someone kept
        out = keyrotate.rotate(self.home)
        st = json.loads(Path(out["statement"]).read_text("utf-8"))
        forged = {**st, "new_kid": "atl_0000000000000000"}
        self.assertTrue(keyrotate.check_statement(forged))
        from verfy.receipts import Ledger
        from verfy.canonical import digest
        Ledger(out["old_ledger"], stolen).append(  # a receipt signed with the old key after the hand-over
            agent="x", session="s", action={"server": "", "tool": "late", "arguments": {}}, decision={"verdict": "allow", "findings": []},
            outcome={"status": "ok", "result_sha256": None}, policy_sha256=digest({}))
        self.assertIn("does not end at the head", " ".join(keyrotate.verify_rotation(st, Path(out["old_ledger"]))))
        other = Key.generate()
        self.assertTrue(keyrotate.check_statement({**st, "new_public": __import__("verfy.receipts", fromlist=["b64u"]).b64u(other.public)}))

    def test_enrolled_machine_needs_force(self):
        (self.home / "team.json").write_text("{}", "utf-8")
        with self.assertRaises(ValueError):
            keyrotate.rotate(self.home)
        self.assertTrue(keyrotate.rotate(self.home, force=True)["new_kid"])


class DlpBothErrors(unittest.TestCase):
    def test_no_false_alarm_on_harmless_text(self):
        res = dlpmutate.false_alarms()
        self.assertGreaterEqual(res["sent"], 1600)
        self.assertEqual(res["alarms"], [], res["alarms"][:5])


class Decisions(unittest.TestCase):
    """docs/spec/decisions.md: a decision is never weakened on the way to an agent."""

    def out(self, verdict):
        return hook._output(verdict, "because")

    def test_deny_blocks_everywhere(self):
        self.assertEqual(hook.codex_answer(self.out("deny"), {})[0]["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(hook.gemini_answer(self.out("deny"), {})[0]["decision"], "deny")
        self.assertEqual(hook.copilot_answer(self.out("deny"), {})[0]["permissionDecision"], "deny")
        d = hook.devin_answer(self.out("deny"), {})
        self.assertEqual((d[0]["decision"], d[2]), ("block", 2))
        for ev in ("beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse"):
            self.assertEqual(hook.cursor_answer(self.out("deny"), ev)["permission"], "deny", ev)

    def test_ask_asks_or_denies_never_allows(self):
        self.assertEqual(hook.gemini_answer(self.out("ask"), {})[0]["decision"], "deny")  # 0.82.0: never an ask in Gemini
        self.assertEqual(hook.copilot_answer(self.out("ask"), {})[0]["permissionDecision"], "ask")
        self.assertEqual(hook.cursor_answer(self.out("ask"), "beforeShellExecution")["permission"], "ask")
        self.assertEqual(hook.cursor_answer(self.out("ask"), "beforeMCPExecution")["permission"], "ask")
        # where nobody can be asked, an ask is a deny that says why
        codex = hook.codex_answer(self.out("ask"), {})[0]["hookSpecificOutput"]
        self.assertEqual(codex["permissionDecision"], "deny")
        self.assertIn("cannot wait for a person", codex["permissionDecisionReason"])
        devin = hook.devin_answer(self.out("ask"), {})
        self.assertEqual((devin[0]["decision"], devin[2]), ("block", 2))
        for ev in ("beforeReadFile", "preToolUse"):
            self.assertEqual(hook.cursor_answer(self.out("ask"), ev)["permission"], "deny", ev)

    def test_allow_passes(self):
        self.assertEqual(hook.codex_answer(None, {}), (None, None, 0))
        self.assertEqual(hook.devin_answer(None, {})[2], 0)
        self.assertEqual(hook.cursor_answer(None, "beforeShellExecution")["permission"], "allow")
        self.assertEqual(hook.gemini_answer(None, {})[0], {})


def _has(mod):
    import importlib.util
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


NEED = os.environ.get("VERFY_INTEGRATIONS_NEW") == "1"  # CI: the framework must be there, a skip is a failure


def _make_fn(name, args, body):
    """A plain function called ``name`` with one typed parameter per argument, that runs ``body``."""
    params = ", ".join(f"{k}: {type(v).__name__}" for k, v in args.items())
    call = ", ".join(f"{k!r}: {k}" for k in args)
    lines = [f"def {name}({params}) -> str:", f"    {name.replace('_', ' ')!r}", f"    return _body(**{{{call}}})"]
    ns = {"_body": lambda **a: (lambda v: json.dumps(v) if isinstance(v, dict) else v)(body(**a))}
    exec("\n".join(lines) + "\n", ns)  # noqa: S102 - a test builds a tool with the right signature
    return ns[name]


class AdapterContracts(unittest.TestCase):
    """Both new adapters through the conformance kit: first the way their frameworks call them, then the frameworks."""

    def test_adk_plugin_the_way_adk_calls_it(self):
        import asyncio
        from verfy.integrations import conformance
        from verfy.integrations.google_adk import VerfyAdkPlugin

        class Tool:
            def __init__(self, name):
                self.name = name

        def run(recorder, name, args, body):
            plugin, tool, ctx = VerfyAdkPlugin(recorder), Tool(name), object()

            async def go():
                skip = await plugin.before_tool_callback(tool=tool, tool_args=args, tool_context=ctx)
                if skip is not None:
                    return skip
                try:
                    result = {"result": body(**args)}
                except Exception as e:
                    await plugin.on_tool_error_callback(tool=tool, tool_args=args, tool_context=ctx, error=e)
                    raise
                await plugin.after_tool_callback(tool=tool, tool_args=args, tool_context=ctx, result=result)
                return result
            return asyncio.run(go())
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    def test_pydantic_toolset_the_way_pydantic_calls_it(self):
        import asyncio
        from verfy.integrations import conformance
        from verfy.integrations.pydantic_ai import VerfyToolset

        class Inner:
            def __init__(self, fns):
                self.fns = fns

            async def call_tool(self, name, tool_args, ctx, tool):
                return self.fns[name](**tool_args)

        def run(recorder, name, args, body):
            ts = VerfyToolset(Inner({name: body}), recorder=recorder)
            return asyncio.run(ts.call_tool(name, args, None, None))
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    @unittest.skipUnless(_has("pydantic_ai") or NEED, "pydantic-ai is not installed")
    def test_pydantic_ai_for_real(self):
        import asyncio
        from pydantic_ai import Agent
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
        from pydantic_ai.models.function import FunctionModel
        from pydantic_ai.toolsets import FunctionToolset
        from verfy.integrations import conformance
        from verfy.integrations.pydantic_ai import VerfyToolset

        def run(recorder, name, args, body):
            def script(messages, info):
                returned = [p for m in messages for p in getattr(m, "parts", []) if getattr(p, "part_kind", "") == "tool-return"]
                if not returned:
                    return ModelResponse(parts=[ToolCallPart(name, args)])
                return ModelResponse(parts=[TextPart(str(returned[-1].content))])
            agent = Agent(FunctionModel(script), toolsets=[VerfyToolset(FunctionToolset(tools=[_make_fn(name, args, body)]), recorder=recorder)])
            return asyncio.run(agent.run("go")).output
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    @unittest.skipUnless(_has("google.adk") or NEED, "google-adk is not installed")
    def test_google_adk_for_real(self):
        import asyncio
        from verfy.integrations import conformance
        from verfy.integrations.google_adk import VerfyAdkPlugin

        def run(recorder, name, args, body):
            async def go():
                from google.adk.agents import LlmAgent
                from google.adk.apps import App
                from google.adk.models.base_llm import BaseLlm
                from google.adk.models.llm_response import LlmResponse
                from google.adk.runners import InMemoryRunner
                from google.genai import types

                class Scripted(BaseLlm):
                    model: str = "scripted"

                    async def generate_content_async(self, llm_request, stream=False):
                        done = [p.function_response for c in llm_request.contents for p in (c.parts or []) if p.function_response]
                        if done:
                            part = types.Part(text=json.dumps(done[-1].response, default=str))
                        else:
                            part = types.Part(function_call=types.FunctionCall(name=name, args=args))
                        yield LlmResponse(content=types.Content(role="model", parts=[part]))

                agent = LlmAgent(name="agent", model=Scripted(), tools=[_make_fn(name, args, body)])
                runner = InMemoryRunner(app=App(name="verfy_test", root_agent=agent, plugins=[VerfyAdkPlugin(recorder)]))
                session = await runner.session_service.create_session(app_name="verfy_test", user_id="u")
                text = ""
                async for ev in runner.run_async(user_id="u", session_id=session.id,
                                                 new_message=types.Content(role="user", parts=[types.Part(text="go")])):
                    for part in (ev.content.parts if ev.content and ev.content.parts else []):
                        text += part.text or ""
                return text
            return asyncio.run(go())
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))


if __name__ == "__main__":
    unittest.main()
