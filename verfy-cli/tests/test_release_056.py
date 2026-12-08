"""0.56.0: personal data however it is hidden, the adapter conformance kit run on every adapter, offline grace, and the
container and Kubernetes runtimes."""

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import dlpmutate  # noqa: E402
from verfy.integrations import conformance  # noqa: E402
from verfy.precheck import check, load_policy  # noqa: E402

POL = load_policy({"home": "/home/you", "workspace": "/home/you/project"})


def has(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def make_fn(name: str, args: dict, body):
    """A plain function called ``name`` with one typed parameter per argument, that runs ``body``."""
    params = ", ".join(f"{k}: {type(v).__name__}" for k, v in args.items())
    src = f"def {name}({params}) -> str:\n    '''{name.replace('_', ' ')}'''\n    return _body(**{{{', '.join(repr(k) + ': ' + k for k in args)}}})\n"
    ns: dict = {"_body": body}
    exec(src, ns)  # noqa: S102 - test code builds a tool with the right signature
    return ns[name]


def wrap(body):
    """Frameworks pass results on as text: keep dicts readable."""
    def run(**a):
        v = body(**a)
        return json.dumps(v) if isinstance(v, dict) else v
    return run


class PersonalData(unittest.TestCase):
    def test_red_team_has_no_miss_but_the_accepted(self):
        res = dlpmutate.run()
        self.assertGreaterEqual(res["variants"], 680)
        self.assertEqual(res["misses"], [], dlpmutate.report(res))
        self.assertTrue(all((m["kind"], m["hidden"]) in dlpmutate.ACCEPTED for m in res["accepted"]))

    def test_everyday_text_is_not_personal_data(self):
        for body in ("orders 4012-8888-1234 and 202-555-0143-77 shipped 2026-12-08, build 1.2.3",
                     "fixed in 3f2a9c1e7b4d and 550e8400-e29b-41d4-a716-446655440000",
                     "The meeting is at 10:30 in room 4B; bring the Q3 slides (v2.4.1).",
                     "invoice INV-2026-000123, amount 1,250.00 USD, due 2027-01-07"):
            d = check({"server": "mail", "tool": "send_email", "arguments": {"to": "a@example.com", "body": body}}, POL)
            self.assertFalse([f for f in d["findings"] if f["rule"].startswith("VFY-DLP")], body)


class Conformance(unittest.TestCase):
    def test_reference_adapter(self):
        res = conformance.check(conformance.reference)
        self.assertTrue(res["ok"], conformance.report(res))

    def test_a_broken_adapter_fails(self):
        def careless(recorder, name, args, body):  # runs the tool without asking Verfy
            return body(**args)
        res = conformance.check(careless)
        failed = {c["name"] for c in res["checks"] if not c["ok"]}
        self.assertIn("denied-does-not-run", failed)
        self.assertIn("fail-closed", failed)

    @unittest.skipUnless(has("llama_index.core"), "llama-index-core is not installed")
    def test_llamaindex(self):
        from llama_index.core.tools import FunctionTool
        from verfy.integrations.llamaindex import guard_tools

        def run(recorder, name, args, body):
            (tool,) = guard_tools([FunctionTool.from_defaults(fn=make_fn(name, args, wrap(body)))], recorder)
            out = asyncio.run(tool.acall(**args))
            if out.is_error:
                raise RuntimeError(str(out.content))
            return str(out.content)
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    @unittest.skipUnless(has("autogen_core"), "autogen-core is not installed")
    def test_autogen(self):
        from autogen_core import CancellationToken
        from autogen_core.tools import FunctionTool
        from verfy.integrations.autogen import guard_tools

        def run(recorder, name, args, body):
            (tool,) = guard_tools([FunctionTool(make_fn(name, args, wrap(body)), description=name)], recorder)
            return asyncio.run(tool.run_json(args, CancellationToken(), call_id=os.urandom(8).hex()))
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    @unittest.skipUnless(has("langgraph") and has("langchain_core"), "langgraph is not installed")
    def test_langgraph(self):
        from langchain_core.messages import AIMessage
        from langchain_core.tools import tool as lc_tool
        from langgraph.graph import END, START, MessagesState, StateGraph
        from langgraph.prebuilt import ToolNode
        from verfy.integrations.langchain import VerfyCallbackHandler

        def run(recorder, name, args, body):
            t = lc_tool(make_fn(name, args, wrap(body)))
            graph = StateGraph(MessagesState)
            graph.add_node("tools", ToolNode([t]))
            graph.add_edge(START, "tools")
            graph.add_edge("tools", END)
            cid = os.urandom(8).hex()
            out = graph.compile().invoke({"messages": [AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": cid}])]},
                                         config={"callbacks": [VerfyCallbackHandler(recorder)]})
            return str(out["messages"][-1].content)
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))

    @unittest.skipUnless(has("semantic_kernel"), "semantic-kernel is not installed")
    def test_semantic_kernel(self):
        from semantic_kernel import Kernel
        from semantic_kernel.functions import KernelArguments, kernel_function
        from verfy.integrations.semantic_kernel import guard_kernel

        def run(recorder, name, args, body):
            fn = make_fn(name, args, wrap(body))

            class Plugin:
                pass
            setattr(Plugin, name, staticmethod(kernel_function(name=name, description=name)(fn)))
            kernel = Kernel()
            kernel.add_plugin(Plugin(), plugin_name="p")
            guard_kernel(kernel, recorder)
            return str(asyncio.run(kernel.invoke(kernel.get_function("p", name), KernelArguments(**args))))
        res = conformance.check(run)
        self.assertTrue(res["ok"], conformance.report(res))


class OfflineGrace(unittest.TestCase):
    def test_a_recent_answer_stands_in_then_fails_closed(self):
        import time as _t
        from verfy import identity, team
        from verfy.receipts import Key
        from verfy.recorder import ActionDenied, Recorder
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp)
            owner, agent = Key.generate(), Key.generate()
            agent.save(h / "a.json")
            m = identity.mandate(owner, to_public=agent.public, to_agent="a", task="Rent one server for the demo")
            rec = Recorder("a", home=h, key=h / "a.json", delegation=m, upload="off", policy_rules=False, budget="cloud", offline_grace=60)
            with mock.patch.object(team, "mandate_status", return_value=[]):
                rec.guard("list", args={})
            rec._revoked_cache = None
            with mock.patch.object(team, "mandate_status", side_effect=OSError("offline")):
                self.assertEqual(rec.guard("list", args={})["verdict"], "allow")  # within the grace
                rec._cloud_ok_at -= 120
                rec._revoked_cache = None
                with self.assertRaises(ActionDenied):
                    rec.guard("list", args={})
            strict = Recorder("b", home=h, key=h / "a.json", delegation=m, upload="off", policy_rules=False, budget="cloud")
            with mock.patch.object(team, "mandate_status", side_effect=OSError("offline")):
                with self.assertRaises(ActionDenied):
                    strict.guard("list", args={})  # no grace: fails closed at once


class Containers(unittest.TestCase):
    def test_command_is_narrow(self):
        from verfy import container
        cmd = container.command("python:3.13-slim", ["python", "-V"], ".", exe="docker")
        for flag in ("--read-only", "--network", "none", "--cap-drop", "ALL", "no-new-privileges", "--pids-limit"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[-3:], ["python:3.13-slim", "python", "-V"])
        self.assertIn("bridge", container.command("img", ["x"], ".", network="bridge"))
        with self.assertRaises(ValueError):
            container.command("--privileged", ["x"], ".")
        with self.assertRaises(ValueError):
            container.command("img", ["x"], ".", network="host")

    def test_k8s_egress(self):
        from verfy import container
        yaml = container.egress({"network": {"allow": ["api.github.com", "*.pypi.org", "bad host!"]}}, "coder", "agents")
        self.assertIn("kind: NetworkPolicy", yaml)
        self.assertIn("kind: CiliumNetworkPolicy", yaml)
        self.assertIn('matchName: "api.github.com"', yaml)
        self.assertIn('matchPattern: "*.pypi.org"', yaml)
        self.assertNotIn("bad host", yaml)
        self.assertIn("namespace: agents", yaml)
        only = container.egress({"network": {"allow": []}}, "coder")
        self.assertNotIn("kind: CiliumNetworkPolicy", only)
        with self.assertRaises(ValueError):
            container.egress({}, "Bad_Name")

    @unittest.skipUnless(sys.platform.startswith("linux") and os.environ.get("CI") and __import__("shutil").which("docker"), "Docker on a Linux CI runner")
    def test_real_container(self):
        import subprocess
        with tempfile.TemporaryDirectory() as ws:
            script = "echo hi > /work/inside.txt; (touch /etc/outside 2>/dev/null && echo WROTE-ROOT) || echo root-read-only; (wget -q -T 3 -O- http://example.com >/dev/null 2>&1 && echo NET) || echo no-network"
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--container", "alpine:3.20", "--", "sh", "-c", script],
                               cwd=ws, capture_output=True, text=True, timeout=300, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
            self.assertIn("root-read-only", r.stdout, r.stderr)
            self.assertIn("no-network", r.stdout, r.stderr)
            self.assertTrue(Path(ws, "inside.txt").exists())


if __name__ == "__main__":
    unittest.main()
