"""0.59.0: calls that went around Verfy found for Codex CLI and Gemini CLI too, and decision time measured under load."""

import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import coverage, speed  # noqa: E402

SID = "5973b6c0-94b8-487b-a530-2aeb6098ae0e"


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Codex(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.now = time.time()
        day = self.root / "2026" / "12" / "08"
        day.mkdir(parents=True)
        lines = [
            {"timestamp": iso(self.now - 300), "type": "session_meta", "payload": {"id": SID, "session_id": SID, "cwd": "/home/you/p"}},
            {"timestamp": iso(self.now - 290), "type": "response_item", "payload": {"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "c1"}},
            {"timestamp": iso(self.now - 280), "type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": "ok"}},
            {"timestamp": iso(self.now - 270), "type": "response_item", "payload": {"type": "custom_tool_call", "name": "apply_patch", "input": "", "call_id": "c2"}},
            {"timestamp": iso(self.now - 260), "type": "response_item", "payload": {"type": "web_search_call", "status": "completed"}},
            {"timestamp": iso(self.now - 250), "type": "response_item", "payload": {"type": "message", "role": "assistant"}},
        ]
        (day / f"rollout-2026-12-08T10-00-00-{SID}.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", "utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_calls_are_counted(self):
        s = coverage.codex_sessions(self.root, days=1, now=self.now)[SID]
        self.assertEqual((s["agent"], s["calls"], s["cwd"]), ("codex", 3, "/home/you/p"))
        self.assertEqual(set(s["tools"]), {"shell", "apply_patch", "web_search"})

    def test_matched_by_session_or_by_time(self):
        sessions = coverage.codex_sessions(self.root, days=1, now=self.now)
        first = {"session": "x", "agent": "claude-code", "issued_at": iso(self.now - 4000)}
        by_id = [first] + [{"session": SID, "agent": "codex", "issued_at": iso(self.now - 285)}] * 3
        self.assertEqual(coverage.report(sessions, by_id)["sessions"][0]["state"], "guarded")
        by_time = [first, {"session": "other-id", "agent": "codex", "issued_at": iso(self.now - 285)}]
        self.assertEqual(coverage.report(sessions, by_time)["sessions"][0]["state"], "partial")  # the web search went unseen
        self.assertEqual(coverage.report(sessions, [first])["sessions"][0]["state"], "unguarded")


class Gemini(unittest.TestCase):
    def test_jsonl_and_legacy_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            chats = Path(tmp) / "abc123" / "chats"
            chats.mkdir(parents=True)
            rec = [{"sessionId": "g-1", "projectHash": "abc123", "startTime": iso(now - 100), "lastUpdated": iso(now)},
                   {"id": "m1", "timestamp": iso(now - 90), "type": "user", "content": "hi"},
                   {"id": "m2", "timestamp": iso(now - 80), "type": "gemini", "content": "",
                    "toolCalls": [{"id": "t1", "name": "run_shell_command", "args": {}, "status": "success", "timestamp": iso(now - 80)},
                                  {"id": "t2", "name": "read_file", "args": {}, "status": "success", "timestamp": iso(now - 79)}]},
                   {"$patch": {"id": "m2", "toolCalls": [{"id": "t1", "result": "ok"}]}}]
            (chats / "session-2026-12-08T10-00-g1aaaaaa.jsonl").write_text("\n".join(json.dumps(x) for x in rec) + "\n", "utf-8")
            old = {"sessionId": "g-2", "projectHash": "abc123", "messages": [
                {"id": "x", "timestamp": iso(now - 50), "type": "gemini", "toolCalls": [{"id": "u1", "name": "web_fetch", "args": {}, "timestamp": iso(now - 50)}]}]}
            (chats / "session-old.json").write_text(json.dumps(old), "utf-8")
            got = coverage.gemini_sessions(Path(tmp), days=1, now=now)
            self.assertEqual({k: v["calls"] for k, v in got.items()}, {"g-1": 2, "g-2": 1})
            self.assertEqual(got["g-1"]["agent"], "gemini")


class Speed(unittest.TestCase):
    def test_parallel_and_memory(self):
        r = speed.parallel(threads=8, per_thread=40)
        self.assertEqual(r["decisions"], 320)
        self.assertGreater(r["per_second"], 0)
        self.assertIn("p95", r)
        m = speed.memory()
        self.assertGreater(m["peak_kib"], 0)


if __name__ == "__main__":
    unittest.main()
