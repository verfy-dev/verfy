"""The one-file bot connectors (connectors/verfy_bot.py and .mjs), both against the same server and the same cases."""
import ast
import asyncio
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent.parent / "connectors"
KEY = "vtk_" + "A" * 43
SOFA, WRONG, PERSON = "Divan 4 500 000 so'm", "Divan 3 900 000 so'm", "Operatorimiz aytadi"
NODE = shutil.which("node")

spec = importlib.util.spec_from_file_location("verfy_bot", HERE / "verfy_bot.py")
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)


class Cloud(BaseHTTPRequestHandler):
    """Verfy's side: one wrong price is stopped; the message says when to misbehave."""
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Cloud.seen.append((self.path, self.headers["Authorization"], body))
        how, out, status = body["message"], {"decision": "send", "send": body["answer"], "why": [], "note": [], "checked": True}, 200
        if body["answer"] == WRONG:
            out = {**out, "decision": "stop", "send": PERSON, "why": [{"fact": "divan", "verdict": "wrong"}]}
        if how == "sekin":
            time.sleep(1.2)
        if how in ("500", "401"):
            status = int(how)
        if how == "302":
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()
            return
        raw = {"axlat": b"<html>", "bosh": b'{"decision":"send","send":" "}', "yoq": b'{"decision":"maybe","send":"x"}', "royxat": b"[]"}.get(how) or json.dumps(out).encode()
        if how == "tomchi":  # a byte at a time: each one starts a socket's own timeout again
            self.send_response(200)
            self.end_headers()
            try:
                for i in range(20):
                    self.wfile.write(raw[i:i + 1])
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def log_message(self, *a):
        pass


BAD = ("500", "401", "302", "axlat", "bosh", "yoq", "royxat", "sekin", "tomchi")
CASES = [["Divan qancha?", SOFA], ["Divan qancha?", WRONG], *[[x, SOFA] for x in BAD], ["", SOFA], [None, SOFA], ["x", ""], ["x", "a" * 20_001]]


class Connectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Cloud)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Cloud.seen.clear()
        bot.log.disabled = True

    def want(self, on_error):
        out = []
        for message, answer in CASES:
            if not answer:
                out.append(["send", answer, False])
            elif message in BAD or len(answer) > 20_000:
                out.append(["send", answer, False] if on_error == "send" else ["stop", "Kuting", False])
            else:
                out.append(["stop", PERSON, True] if answer == WRONG else ["send", answer, True])
        return out

    def test_python(self):
        for on_error in ("send", "stop"):
            got = []
            for message, answer in CASES:
                g = bot.Guard(KEY, url=self.url, on_error=on_error, fallback="Kuting", timeout=0.5)
                start = time.monotonic()
                r = g.ask(message, answer)
                self.assertLess(time.monotonic() - start, 1.0, message)
                got.append([r["decision"], r["send"], r["checked"]])
            self.assertEqual(got, self.want(on_error))
        path, key, body = Cloud.seen[0]
        self.assertEqual((path, key, body), ("/api/v1/truth/guard", "Bearer " + KEY, {"message": "Divan qancha?", "answer": SOFA}))
        self.assertNotIn("/elsewhere", {s[0] for s in Cloud.seen})

    def test_async_and_the_text_only(self):
        g = bot.Guard(KEY, url=self.url)
        self.assertEqual(asyncio.run(g.acheck("Divan qancha?", WRONG)), PERSON)
        self.assertEqual(g.check("Divan qancha?", SOFA), SOFA)

    def test_after_three_failures_customers_do_not_wait(self):
        g = bot.Guard(KEY, url=self.url)
        for _ in range(5):
            self.assertEqual(g.check("500", SOFA), SOFA)
        self.assertEqual(len(Cloud.seen), 3)
        g._rest_until = 0
        self.assertEqual(g.check("Divan qancha?", WRONG), PERSON)

    def test_what_cannot_work_is_said_at_the_start(self):
        with mock.patch.dict(os.environ, {"VERFY_BOT_KEY": ""}):
            for kw in ({}, {"key": "sk_live"}, {"key": KEY + "\r\nX: y"}, {"key": KEY, "on_error": "drop"}, {"key": KEY, "url": "http://verfy.dev"}, {"key": KEY, "url": "ftp://localhost"}):
                with self.subTest(kw=str(kw)[:40]), self.assertRaises(ValueError):
                    bot.Guard(**kw)
        with mock.patch.dict(os.environ, {"VERFY_BOT_KEY": KEY}):
            self.assertEqual(bot.Guard(url=self.url).check("x", SOFA), SOFA)

    def test_the_key_is_not_in_the_log(self):
        bot.log.disabled = False
        with self.assertLogs("verfy_bot") as log:
            for m in ("401", "sekin"):
                bot.Guard(KEY, url=self.url, timeout=0.3).ask(m, SOFA)
        self.assertNotIn(KEY, "".join(log.output))
        self.assertNotIn(SOFA, "".join(log.output))
        self.assertIn("the key is not valid", log.output[0])

    @unittest.skipUnless(NODE, "Node.js is needed")
    def test_node_does_the_same(self):
        code = """import { Guard } from %s;
const [url, key, cases] = JSON.parse(process.argv[1]);
const out = {};
// the first request starts Node's HTTP client, which took over half a second on a busy Windows machine (1 Jan 2027)
await new Guard({ key, url, timeoutMs: 20000, log: () => {} }).ask("Divan qancha?", "warm");
for (const onError of ["send", "stop"]) {
  out[onError] = [];
  for (const [m, a] of cases) {
    const t = Date.now();
    const r = await new Guard({ key, url, onError, fallback: "Kuting", timeoutMs: 500, log: () => {} }).ask(m, a);
    if (Date.now() - t > 1000) throw new Error("slow: " + m);
    out[onError].push([r.decision, r.send, r.checked]);
  }
}
const said = [];
const g = new Guard({ key, url, log: (x) => said.push(x) });
for (let i = 0; i < 5; i++) await g.check("500", "x");
out.text = await new Guard({ key, url }).check("Divan qancha?", cases[1][1]);
out.said = said;
out.refused = [{ key: "" }, { key: "sk_live" }, { key: key + "\\r\\nX: y" }, { key, onError: "drop" }, { key, url: "http://verfy.dev" }, { key, url: "ftp://localhost" }]
  .filter((o) => { try { new Guard(o); return false; } catch { return true; } }).length;
console.log(JSON.stringify(out));
process.exit(0);""" % json.dumps((HERE / "verfy_bot.mjs").as_uri())
        r = subprocess.run([NODE, "--input-type=module", "-e", code, "--", json.dumps([self.url, KEY, CASES])], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        out = json.loads(r.stdout)
        for on_error in ("send", "stop"):
            self.assertEqual(out[on_error], self.want(on_error))
        self.assertEqual((out["text"], out["refused"], len(out["said"])), (PERSON, 6, 5))
        self.assertEqual(sum(b["answer"] == "x" for _, _, b in Cloud.seen), 3)
        self.assertNotIn(KEY, "".join(out["said"]))

    def test_the_guides_say_what_the_files_do(self):
        """The lines a person copies are lines that exist, in both languages."""
        for name in ("README.md", "README.uz.md"):
            text = (HERE / name).read_text("utf-8")
            for x in ("verfy_bot.py", "verfy_bot.mjs", "VERFY_BOT_KEY", "guard.acheck(message.text, reply)", "guard.check(ctx.message.text, reply)", "verfy truth connect", "on_error", "onError"):
                self.assertIn(x, text, name)
        used = {(n.module if isinstance(n, ast.ImportFrom) else a.name).split(".")[0] for n in ast.walk(ast.parse((HERE / "verfy_bot.py").read_text("utf-8")))
                if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        self.assertEqual(used - sys.stdlib_module_names, set())  # nothing to install


if __name__ == "__main__":
    unittest.main()
