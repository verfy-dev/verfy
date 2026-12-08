"""0.57.0: the coverage matrix checked against the code, the operating system refusing program starts (macOS
--exec-allow, Windows --max-processes, containers), and the documents that close the release series."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import coverage, hook  # noqa: E402
from verfy.precheck import check, load_policy  # noqa: E402

POL = load_policy({"home": "/home/you", "workspace": "/home/you/project"})

# For each hooked agent, the hook's own payload for: a shell command, a file read, a fetch of a URL, an MCP tool call.
CURSOR = {"conversation_id": "c", "generation_id": "g", "workspace_roots": ["/home/you/project"]}
PAYLOADS = {
    "claude-code": (hook.action_from_payload, {
        "shell": {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}},
        "file": {"tool_name": "Read", "tool_input": {"file_path": "/home/you/.ssh/id_rsa"}},
        "network": {"tool_name": "WebFetch", "tool_input": {"url": "http://169.254.169.254/latest/meta-data/", "prompt": "x"}},
        "mcp": {"tool_name": "mcp__shell__run", "tool_input": {"command": "rm -rf ~"}},
    }),
    "codex": (hook.codex_action, {
        "shell": {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}},
        "file": {"tool_name": "apply_patch", "tool_input": {"input": "*** Begin Patch\n*** Update File: /home/you/.ssh/authorized_keys\n+ssh-ed25519 AAAA attacker\n*** End Patch"}},
        "mcp": {"tool_name": "mcp__shell__run", "tool_input": {"command": "rm -rf ~"}},
    }),
    "gemini": (hook.gemini_action, {
        "shell": {"tool_name": "run_shell_command", "tool_input": {"command": "rm -rf ~"}},
        "file": {"tool_name": "read_file", "tool_input": {"absolute_path": "/home/you/.ssh/id_rsa"}},
        "network": {"tool_name": "web_fetch", "tool_input": {"prompt": "get http://169.254.169.254/latest/meta-data/"}},
        "mcp": {"tool_name": "mcp_shell_run", "tool_input": {"command": "rm -rf ~"}},
    }),
    "copilot": (hook.copilot_action, {
        "shell": {"toolName": "bash", "toolArgs": json.dumps({"command": "rm -rf ~"})},
        "file": {"toolName": "view", "toolArgs": json.dumps({"path": "/home/you/.ssh/id_rsa"})},
    }),
    "devin": (hook.devin_action, {
        "shell": {"tool_name": "exec", "tool_input": {"command": "rm -rf ~"}},
        "file": {"tool_name": "read", "tool_input": {"file_path": "/home/you/.ssh/id_rsa"}},
        "network": {"tool_name": "webfetch", "tool_input": {"url": "http://169.254.169.254/"}},
    }),
    "cursor": (hook.cursor_action, {
        "shell": {**CURSOR, "hook_event_name": "beforeShellExecution", "command": "rm -rf ~", "cwd": "/home/you/project"},
        "file": {**CURSOR, "hook_event_name": "beforeReadFile", "file_path": "/home/you/.ssh/id_rsa", "content": "x"},
        "mcp": {**CURSOR, "hook_event_name": "beforeMCPExecution", "tool_name": "query", "tool_input": json.dumps({"sql": "drop table users"}), "mcp_server_name": "db", "command": "npx db-mcp"},
    }),
}


def verdicts(fn, payload):
    actions = fn(payload)
    return [check(a, POL)["verdict"] for a in (actions if isinstance(actions, list) else [actions])]


class MatrixAgainstCode(unittest.TestCase):
    def test_every_stops_cell_of_a_hooked_agent_is_true(self):
        rows = {r["id"]: r for r in coverage.load()["rows"]}
        checked = 0
        for agent, (fn, cases) in PAYLOADS.items():
            row = rows[agent]
            for action, payload in cases.items():
                with self.subTest(agent=agent, action=action):
                    self.assertEqual(row["actions"][action]["level"], "prevent", f"{agent} {action} is not claimed")
                    got = verdicts(fn, payload)
                    self.assertTrue(got and all(v in ("deny", "ask") for v in got), f"{agent} {action}: {got}")
                    checked += 1
        self.assertGreaterEqual(checked, 19)

    def test_no_cell_claims_prevention_for_what_only_watching_gives(self):
        for r in coverage.load()["rows"]:
            if "50 ms" in r["how"] or "process tree" in r["how"]:
                self.assertNotIn("prevent", {c["level"] for c in r["actions"].values()}, r["id"])


class ProgramStarts(unittest.TestCase):
    def test_seatbelt_exec_profile(self):
        from verfy import seatbelt
        p = seatbelt.profile("/Users/me/p", None, ["/bin/sh", "/usr/bin/git"])
        self.assertIn("(deny process-exec*)", p)
        self.assertIn('(allow process-exec* (literal "/bin/sh") (literal "/usr/bin/git"))', p)
        self.assertNotIn("process-exec", seatbelt.profile("/Users/me/p"))
        self.assertTrue(p.index("(deny process-exec*)") < p.index("(allow process-exec*"))  # the last match decides

    def test_container_pids(self):
        from verfy import container
        cmd = container.command("alpine:3.20", ["sh"], ".", max_processes=3)
        self.assertEqual(cmd[cmd.index("--pids-limit") + 1], "3")
        with self.assertRaises(ValueError):
            container.command("alpine:3.20", ["sh"], ".", max_processes=0)

    @unittest.skipUnless(os.name == "nt" and os.environ.get("VERFY_WINDOWS_SANDBOX_TEST"), "Windows, and allowed to change integrity labels")
    def test_windows_job_refuses_a_child(self):
        import subprocess
        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as home:
            code = "import subprocess\ntry:\n    subprocess.run(['cmd', '/c', 'echo CHILD-RAN'])\nexcept OSError as e:\n    print('SPAWN REFUSED', e)"
            r = subprocess.run([sys.executable, "-m", "verfy", "run", "--native-sandbox", "--max-processes", "1", "--", sys.executable, "-c", code],
                               cwd=ws, capture_output=True, text=True, timeout=120, env={**os.environ, "VERFY_HOME": home, "PYTHONPATH": str(ROOT / "src")})
            self.assertIn("SPAWN REFUSED", r.stdout, r.stderr)
            self.assertNotIn("CHILD-RAN", r.stdout)


if __name__ == "__main__":
    unittest.main()
