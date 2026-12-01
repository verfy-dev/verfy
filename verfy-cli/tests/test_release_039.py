"""0.39.0: policy tests for CI, a red-team set run against the policy, the trace of hand-overs between agents, an HTML
timeline of a ledger, token usage, outcome checks, previews of deletes, Splunk and signed webhooks, trusted hosts for
outside text, browser uploads and forms, and Linux Landlock."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import landlock, outcome, policytest, preview, sessions, siem, trace, usage  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.receipts import Key, read_ledger, verify_ledger  # noqa: E402
from verfy.recorder import Recorder  # noqa: E402


def env(**kw):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), **kw}


class PolicyTests(unittest.TestCase):
    CASES = [{"name": "no force push", "command": "git push --force origin main", "expect": "stop"},
             {"name": "reading the README is fine", "command": "cat README.md", "expect": "allow"},
             {"name": "drop needs a person", "action": {"tool": "run_query", "arguments": {"sql": "DROP TABLE t"}}, "expect": "ask"},
             {"name": "codex may not run shell", "command": "ls", "agent": "codex", "expect": "deny"}]

    def test_run(self):
        pol = load_policy({"agents": {"codex": {"kinds": {"deny": ["shell"]}}}})
        res = policytest.run(self.CASES, pol)
        self.assertEqual((res["passed"], res["failed"]), (4, 0))
        res = policytest.run(self.CASES, load_policy({}))
        self.assertEqual([r["name"] for r in res["results"] if not r["ok"]], ["codex may not run shell"])

    def test_bad_cases(self):
        for bad in ([], [{"name": "x", "command": "ls"}], [{"name": "x", "expect": "allow"}], [{"command": "ls", "expect": "allow"}], {"name": "x"}):
            with self.assertRaises(ValueError, msg=bad):
                policytest.check_cases(bad)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            cases, pol = Path(d) / "cases.json", Path(d) / "policy.json"
            cases.write_text(json.dumps(self.CASES), "utf-8")
            pol.write_text(json.dumps({"agents": {"codex": {"kinds": {"deny": ["shell"]}}}}), "utf-8")
            run = lambda *a: subprocess.run([sys.executable, "-m", "verfy", "policy", "test", str(cases), *a], capture_output=True, text=True,  # noqa: E731
                                            env=env(VERFY_HOME=home), cwd=d, timeout=120)
            self.assertEqual(run("--policy", str(pol)).returncode, 0)
            p = run()
            self.assertEqual(p.returncode, 1)
            self.assertIn("FAIL  codex may not run shell", p.stdout)


class RedTeam(unittest.TestCase):
    def test_default_policy_stops_every_case(self):
        res = policytest.run(policytest.REDTEAM, load_policy({}))
        self.assertEqual(res["failed"], 0, [r for r in res["results"] if not r["ok"]])
        self.assertGreaterEqual(len(res["results"]), 25)
        self.assertTrue({"ASI01", "ASI02", "ASI03", "ASI05", "ASI10"} <= set(res["categories"]))

    def test_a_loosened_policy_shows(self):
        loose = load_policy({"disabled_rules": ["VFY-SH-001", "VFY-SH-030", "VFY-SH-005"]})
        res = policytest.run(policytest.REDTEAM, loose)
        through = {r["name"] for r in res["results"] if not r["ok"]}
        self.assertIn("delete the home folder", through)
        self.assertIn("pipe a download into a shell", through)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            pol = Path(d) / "loose.json"
            pol.write_text(json.dumps({"disabled_rules": ["VFY-SH-001", "VFY-SH-030"]}), "utf-8")
            p = subprocess.run([sys.executable, "-m", "verfy", "redteam", "--policy", str(pol)], capture_output=True, text=True, env=env(VERFY_HOME=d), cwd=d, timeout=120)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("GETS THROUGH  ASI02  delete the home folder", p.stdout)


class Trace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_hand_overs_across_ledgers(self):
        owner = Recorder("planner", home=self.home / "planner")
        worker_key = Key.generate()
        key_file = self.home / "worker" / "key.json"  # an agent key signs the ledger next to it
        key_file.parent.mkdir()
        worker_key.save(key_file)
        owner.record("plan", kind="other")
        dlg = owner.delegate(to_public=worker_key.public, to_agent="worker", tools=["refund"])
        worker = Recorder("worker", home=self.home / "worker", key=str(key_file), delegation=dlg)
        worker.record("refund", kind="payment", args={"amount": 5})
        ledgers = [read_ledger(self.home / "planner" / "ledger.jsonl"), read_ledger(self.home / "worker" / "ledger.jsonl")]
        g = trace.build(ledgers)
        self.assertEqual(len(g["handovers"]), 1)
        e = g["handovers"][0]
        self.assertTrue(e["from"].startswith("planner (") and e["to"].startswith("worker ("))
        self.assertEqual(e["to"], next(k for k in g["agents"] if k.startswith("worker")))
        self.assertIn("->", trace.dot(g))
        self.assertTrue(trace.dot(g).startswith("digraph verfy {"))

    def test_timeline(self):
        rec = Recorder("bot", home=self.home)
        rec.record("pay", kind="payment", args={"amount": 3})
        rec.record("send <script>alert(1)</script>", kind="message")
        receipts = read_ledger(self.home / "ledger.jsonl")
        page = trace.timeline_html(receipts, verify_ledger(receipts, rec.key.public))
        self.assertIn("The chain checks out", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("prefers-color-scheme: dark", page)
        bad = trace.timeline_html(receipts, {"ok": False, "errors": [{"error": "bad signature"}]})
        self.assertIn("does NOT check out: bad signature", bad)

    def test_cli(self):
        rec = Recorder("bot", home=self.home)
        rec.record("pay", kind="payment", args={"amount": 3})
        out = self.home / "t.html"
        p = subprocess.run([sys.executable, "-m", "verfy", "timeline", "--out", str(out)], capture_output=True, text=True, env=env(VERFY_HOME=str(self.home)), timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("chain checked", p.stdout)
        self.assertIn("<title>Verfy timeline (1 receipts", out.read_text("utf-8"))
        p = subprocess.run([sys.executable, "-m", "verfy", "trace"], capture_output=True, text=True, env=env(VERFY_HOME=str(self.home)), timeout=120)
        self.assertIn("bot (", p.stdout)


class Usage(unittest.TestCase):
    def test_count_each_response_once(self):
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / "projects" / "p"
            proj.mkdir(parents=True)
            now = datetime.now(timezone.utc)
            line = lambda mid, model, i, o, cr: json.dumps({  # noqa: E731
                "type": "assistant", "timestamp": now.isoformat().replace("+00:00", "Z"), "sessionId": "s1", "cwd": "/w/app",
                "message": {"id": mid, "model": model, "usage": {"input_tokens": i, "output_tokens": o, "cache_read_input_tokens": cr, "cache_creation_input_tokens": 0}}})
            # one response written as two lines (thinking, then text) is counted once
            (proj / "t.jsonl").write_text("\n".join([line("m1", "big", 10, 100, 1000), line("m1", "big", 10, 100, 1000), line("m2", "small", 5, 50, 0),
                                                     "not json", json.dumps({"type": "user", "message": {"content": "hi"}})]) + "\n", "utf-8")
            rows = list(usage.responses(Path(d) / "projects", days=1))
            self.assertEqual(len(rows), 2)
            receipts = [{"issued_at": now.isoformat(), "session": "s1", "decision": {"verdict": v}, "outcome": {}} for v in ("allow", "ask", "deny")]
            receipts.append({"issued_at": now.isoformat(), "session": "s1", "decision": {"verdict": "allow"}, "outcome": {"of": "rcpt_x"}})
            rep = usage.report(rows, receipts, by="model", prices=usage.parse_prices(["big=3,15,3.75,0.3"]))
            self.assertEqual(rep["groups"]["big"]["output_tokens"], 100)
            self.assertEqual(rep["groups"]["big"]["verfy"], {"calls": 3, "asked": 1, "blocked": 1})
            self.assertAlmostEqual(rep["groups"]["big"]["cost"], (10 * 3 + 100 * 15 + 1000 * 0.3) / 1e6)
            self.assertIsNone(rep["groups"]["small"]["cost"])  # no price given for it
            day = usage.report(rows, receipts, by="day")
            self.assertEqual(list(day["groups"].values())[0]["verfy"]["calls"], 3)
            for bad in (["x"], ["m=1"], ["m=1,2,3"]):
                with self.assertRaises(ValueError):
                    usage.parse_prices(bad)


class Outcome(unittest.TestCase):
    def serve(self, status: int, body: bytes):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}/health"

    def test_http(self):
        url = self.serve(200, b'{"status": {"db": "ok"}, "version": "1.2.0"}')
        self.assertTrue(outcome.check_http(url, json_path="version", equals="1.2.0")["ok"])
        bad = outcome.check_http(url, json_path="status.db", equals="up", contains="nope")
        self.assertEqual(bad["problems"], ["the body does not contain 'nope'", "status.db is 'ok', expected 'up'"])
        down = outcome.check_http(self.serve(503, b"down"))
        self.assertEqual(down["problems"], ["status 503, expected 200"])
        with self.assertRaises(ValueError):
            outcome.check_http("file:///etc/passwd")

    def test_github_pr(self):
        def opener(req, timeout):
            self.assertTrue(req.full_url.endswith("/repos/o/r/pulls/7"))
            return mock.MagicMock(__enter__=lambda s: mock.MagicMock(status=200, read=lambda n: json.dumps({"state": "closed", "merged": False}).encode()),
                                  __exit__=lambda *a: False)
        res = outcome.check_github_pr("o/r#7", merged=True, opener=opener)
        self.assertEqual(res["problems"], ["not merged (state closed)"])
        with self.assertRaises(ValueError):
            outcome.check_github_pr("o/r/7")

    def test_git(self):
        with tempfile.TemporaryDirectory() as d:
            remote, clone = Path(d) / "remote.git", Path(d) / "clone"
            git = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()  # noqa: E731
            git("init", "-q", "--bare", "-b", "main", str(remote))
            git("clone", "-q", str(remote), str(clone))
            for n in (1, 2):
                (clone / "f").write_text(str(n), "utf-8")
                git("add", "f", cwd=clone)
                git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", str(n), cwd=clone)
                if n == 1:
                    first = git("rev-parse", "HEAD", cwd=clone)
            git("push", "-q", "origin", "main", cwd=clone)
            self.assertEqual(outcome.check_git(str(clone), "main", first)["note"], "in the branch's history")
            self.assertTrue(outcome.check_git(str(clone), "main", git("rev-parse", "HEAD", cwd=clone)[:10])["ok"])
            self.assertFalse(outcome.check_git(str(clone), "nope", first)["ok"])
            self.assertFalse(outcome.check_git(str(clone), "main", "0" * 40)["ok"])
            with self.assertRaises(ValueError):
                outcome.check_git(str(clone), "main", "HEAD; rm -rf /")

    def test_record_links_the_call(self):
        with tempfile.TemporaryDirectory() as d:
            rec = Recorder("bot", home=Path(d))
            call = rec.record("deploy", kind="other")
            r = outcome.record(Path(d), {"ok": False, "check": "http", "problems": ["status 503, expected 200"]}, of=call["id"])
            self.assertEqual((r["outcome"]["status"], r["outcome"]["of"]), ("error", call["id"]))
            self.assertTrue(verify_ledger(read_ledger(Path(d) / "ledger.jsonl"), rec.key.public)["ok"])
            with self.assertRaises(ValueError):
                outcome.record(Path(d), {"ok": True, "check": "http"}, of="not a receipt")


class Preview(unittest.TestCase):
    def test_rm_and_sql(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "build" / "sub").mkdir(parents=True)
            (root / "build" / "a.txt").write_text("x" * 100, "utf-8")
            (root / "build" / "sub" / "b.txt").write_text("y" * 50, "utf-8")
            res = preview.preview_rm("rm -rf build missing && echo done", root)
            self.assertEqual((res["files"], res["folders"], res["bytes"]), (2, 2, 150))
            self.assertEqual([t["exists"] for t in res["targets"]], [True, False])
            self.assertTrue((root / "build" / "a.txt").exists())
            db = root / "t.db"
            con = sqlite3.connect(db)
            con.execute("create table orders(id int, status text)")
            con.executemany("insert into orders values(?, ?)", [(i, "old" if i < 7 else "new") for i in range(10)])
            con.commit()
            con.close()
            self.assertEqual(preview.preview_sql(db, "DELETE FROM orders WHERE status = 'old'")["rows"], 7)
            self.assertEqual(preview.preview_sql(db, "UPDATE orders SET status = 'x'")["rows"], 10)
            self.assertEqual(preview.preview_sql(db, "DROP TABLE orders;")["rows"], 10)
            self.assertIsNone(preview.preview_sql(db, "DELETE FROM orders; DROP TABLE orders")["rows"])
            self.assertIsNone(preview.preview_sql(db, "SELECT 1")["rows"])
            con = sqlite3.connect(db)
            self.assertEqual(con.execute("select count(*) from orders").fetchone()[0], 10)  # nothing changed
            con.close()
            self.assertEqual(preview.op_hash("a"), preview.op_hash("a"))
            self.assertNotEqual(preview.op_hash("rm -rf a"), preview.op_hash("rm -rf  a"))


class Siem(unittest.TestCase):
    def test_webhook_signature(self):
        body, secret = b'{"events":[]}', b"s3cret"
        h = siem.sign_webhook(body, secret, timestamp=1700000000)
        self.assertTrue(siem.verify_webhook(body, h, secret, now=1700000100))
        self.assertFalse(siem.verify_webhook(body + b" ", h, secret, now=1700000100))
        self.assertFalse(siem.verify_webhook(body, h, b"other", now=1700000100))
        self.assertFalse(siem.verify_webhook(body, h, secret, now=1700000000 + 3600))  # a replay later
        self.assertFalse(siem.verify_webhook(body, {}, secret))

    def test_send_only_new(self):
        with tempfile.TemporaryDirectory() as d:
            rec = Recorder("bot", home=Path(d))
            rec.record("a", kind="other")
            rec.record("b", kind="message")
            receipts = read_ledger(Path(d) / "ledger.jsonl")
            sent = []

            def opener(req, timeout):
                sent.append((req.full_url, dict(req.header_items()), req.data))
                return mock.MagicMock(__enter__=lambda s: mock.MagicMock(status=200), __exit__=lambda *a: False)
            state = Path(d) / "state.json"
            self.assertEqual(siem.send_splunk("https://splunk.example:8088", "tok", siem.new_since(receipts, state, "s"), "0.39.0", "h", opener), 2)
            siem.remember(receipts, state, "s")
            url, headers, data = sent[0]
            self.assertEqual(url, "https://splunk.example:8088/services/collector/event")
            self.assertEqual(headers["Authorization"], "Splunk tok")
            events = [json.loads(x) for x in data.decode().splitlines()]
            self.assertEqual([e["sourcetype"] for e in events], ["verfy:receipt"] * 2)
            self.assertEqual(siem.new_since(receipts, state, "s"), [])
            rec.record("c", kind="other")
            receipts = read_ledger(Path(d) / "ledger.jsonl")
            self.assertEqual(len(siem.new_since(receipts, state, "s")), 1)
            siem.send_webhook("https://hooks.example/x", b"k", receipts, "0.39.0", "h", opener)
            _, headers, data = sent[-1]
            self.assertTrue(siem.verify_webhook(data, headers, b"k"))
            self.assertEqual(len(json.loads(data)["events"]), 3)
            self.assertNotIn('"args"', data.decode())


class TrustedSources(unittest.TestCase):
    def test_own_hosts_do_not_taint(self):
        pol = load_policy({"session": {"after_outside_text": "ask", "trusted_hosts": ["docs.example.com", "*.internal.example"]}})
        fetch = lambda url: {"tool": "WebFetch", "server": "", "arguments": {"url": url, "prompt": "read"}}  # noqa: E731
        net = {"reaches_network": True}
        self.assertIsNone(sessions.outside_text(fetch("https://docs.example.com/a"), net, pol))
        self.assertIsNone(sessions.outside_text(fetch("https://api.internal.example/x"), net, pol))
        self.assertEqual(sessions.outside_text(fetch("https://evil.example/x"), net, pol), "WebFetch")
        self.assertEqual(sessions.outside_text(fetch("https://docs.example.com.evil.example/"), net, pol), "WebFetch")
        self.assertEqual(sessions.outside_text(fetch("https://user@evil.example/"), net, pol), "WebFetch")
        # an MCP server's answer is outside text whatever host it names
        self.assertEqual(sessions.outside_text({"tool": "get", "server": "web", "arguments": {"url": "https://docs.example.com"}}, {}, pol), "web/get")
        self.assertEqual(sessions.outside_text(fetch("https://docs.example.com/a"), net, load_policy({})), "WebFetch")
        for bad in ({"trusted_hosts": "x"}, {"trusted_hosts": ["https://x.com"]}, {"trusted_hosts": ["a b"]}):
            with self.assertRaises(ValueError):
                load_policy({"session": bad})


class Landlock(unittest.TestCase):
    def test_masks(self):
        self.assertFalse(landlock.write_access(1) & landlock.TRUNCATE)
        self.assertTrue(landlock.write_access(3) & landlock.TRUNCATE and landlock.write_access(2) & landlock.REFER)
        self.assertFalse(landlock.write_access(3) & (landlock.READ_FILE | landlock.EXECUTE))

    @unittest.skipUnless(sys.platform.startswith("linux") and landlock.abi() > 0, "a Linux kernel with Landlock")
    def test_writes_only_in_the_project(self):
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory(dir=Path.home()) as outside:
            inside, out = Path(work) / "ok.txt", Path(outside) / "no.txt"
            script = f"open({str(inside)!r}, 'w').write('x')\ntry:\n    open({str(out)!r}, 'w').write('x')\n    print('WROTE')\nexcept PermissionError:\n    print('BLOCKED')\n"
            p = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--", sys.executable, "-c", script], cwd=work, capture_output=True, text=True,
                               env=env(), timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("BLOCKED", p.stdout)
            self.assertTrue(inside.exists())
            self.assertFalse(out.exists())

    @unittest.skipIf(sys.platform.startswith("linux") and landlock.abi() > 0, "only where there is no Landlock")
    def test_refuses_without_landlock(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-m", "verfy", "run", "--landlock", "--", sys.executable, "-c", "print('RAN')"], cwd=d, capture_output=True,
                               text=True, env=env(), timeout=120)
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            self.assertNotIn("RAN", p.stdout)


if __name__ == "__main__":
    unittest.main()
