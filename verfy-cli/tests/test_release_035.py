"""0.35.0: per-agent limits, did:key and agent tokens, a witness's cosignature of Verfy's log, coverage of calls Verfy
never saw, signed registry facts, NIST AI RMF and OWASP Agentic mappings."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import coverage, cosign, ed25519, evidence, identity, witness  # noqa: E402
from verfy.canonical import canonical_bytes, digest  # noqa: E402
from verfy.policy import load_policy, tighten  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import Key, b64u, unb64u  # noqa: E402
from verfy.recorder import ActionDenied, Recorder  # noqa: E402


def env(**kw):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), **kw}


class AgentLimits(unittest.TestCase):
    def test_policy_checks_the_agents_section(self):
        load_policy({"agents": {"codex": {"kinds": {"deny": ["shell"]}, "tools": {"ask": ["github/*"]}}}})
        for bad in ({"agents": []}, {"agents": {"x": {"kinds": {"deny": ["teleport"]}}}}, {"agents": {"x": {"tools": {"allow": ["a"]}}}},
                    {"agents": {"x": {"loosen": {}}}}, {"agents": {"x": {"tools": {"deny": "Bash"}}}}):
            with self.assertRaises(ValueError, msg=bad):
                load_policy(bad)

    def test_a_cloned_policy_may_add_agent_limits(self):
        base = load_policy({"agents": {"codex": {"tools": {"deny": ["a"]}}}})
        out = tighten(base, {"agents": {"codex": {"tools": {"deny": ["b"]}, "kinds": {"ask": ["network", "nonsense"]}}, "ci-*": {"kinds": {"deny": ["payment"]}}}})
        self.assertEqual(out["agents"]["codex"]["tools"]["deny"], ["a", "b"])
        self.assertEqual(out["agents"]["codex"]["kinds"]["ask"], ["network"])
        self.assertEqual(out["agents"]["ci-*"]["kinds"]["deny"], ["payment"])
        self.assertEqual(tighten(base, {})["agents"], base["agents"])

    def test_the_hook_names_the_agent(self):
        pol = load_policy({"agents": {"cursor": {"kinds": {"deny": ["file_delete"]}}}})
        d = check({"tool": "delete_file", "arguments": {"path": "a.txt"}}, pol, {"agent": "cursor"})
        self.assertEqual(d["verdict"], "deny")
        self.assertIn("agent `cursor`", d["findings"][0]["message"])
        self.assertEqual(check({"tool": "delete_file", "arguments": {"path": "a.txt"}}, pol, {"agent": "codex"})["verdict"] != "deny", True)

    def test_sdk_rules_per_agent(self):
        with tempfile.TemporaryDirectory() as d:
            rules = [{"id": "intern-pay", "agent": "intern-*", "kind": "payment", "amount": "amount", "over": 50, "currency": "USD", "then": "deny"}]
            intern = Recorder("intern-1", home=Path(d), rules=rules)
            with self.assertRaises(ActionDenied):
                intern.guard("refund", kind="payment", args={"currency": "USD", "amount": 80})
            senior = Recorder("senior", home=Path(d), rules=rules)
            self.assertEqual(senior.guard("refund", kind="payment", args={"currency": "USD", "amount": 80})["verdict"], "allow")
            self.assertEqual(intern.guard("refund", kind="payment", args={"currency": "USD", "amount": 20})["verdict"], "allow")


class DidAndTokens(unittest.TestCase):
    def setUp(self):
        self.owner = Key.generate()
        self.agent, self.cert = identity.create_agent(self.owner, "billing-bot", days=30)

    def test_did_key(self):
        did = identity.did_key(self.owner.public)
        self.assertTrue(did.startswith("did:key:z6Mk"))  # every Ed25519 did:key starts so
        self.assertEqual(identity.public_from_did(did), self.owner.public)
        self.assertEqual(identity.public_from_did(did + "#" + did[8:]), self.owner.public)
        for bad in ("did:web:x", "did:key:zzz", "did:key:z" + "1" * 10):
            with self.assertRaises(ValueError):
                identity.public_from_did(bad)
        self.assertEqual(identity._unb58(identity._b58(b"\x00\x00\x01\xff")), b"\x00\x00\x01\xff")

    def test_a_token_checks_out(self):
        tok = identity.agent_jwt(self.owner, self.cert, ttl=900, scope=["read:orders", "refund"], audience="https://shop.example")
        res = identity.verify_agent_jwt(tok, self.owner.public, audience="https://shop.example")
        self.assertTrue(res["ok"], res["problems"])
        c = res["claims"]
        self.assertEqual((c["agent"], c["scope"], c["sub"]), ("billing-bot", "read:orders refund", identity.did_key(self.agent.public)))
        self.assertEqual(c["exp"] - c["iat"], 900)
        self.assertEqual(c["cnf"]["jwk"]["x"], b64u(self.agent.public))

    def test_what_fails(self):
        tok = identity.agent_jwt(self.owner, self.cert, ttl=600)
        self.assertFalse(identity.verify_agent_jwt(tok, Key.generate().public)["ok"])
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        self.assertIn("the token has expired", identity.verify_agent_jwt(tok, self.owner.public, now=later)["problems"])
        self.assertFalse(identity.verify_agent_jwt(tok, self.owner.public, audience="https://other.example")["ok"])
        h, p, s = tok.split(".")
        claims = json.loads(unb64u(p))
        claims["scope"] = "admin"
        forged = h + "." + b64u(json.dumps(claims).encode()) + "." + s
        self.assertIn("the owner's signature does not check out", identity.verify_agent_jwt(forged, self.owner.public)["problems"])
        none = b64u(b'{"alg":"none"}') + "." + p + "."
        self.assertFalse(identity.verify_agent_jwt(none, self.owner.public)["ok"])
        rv = identity.revoke(self.owner, self.cert, "left the team")
        self.assertFalse(identity.verify_agent_jwt(tok, self.owner.public, revocations=[rv])["ok"])
        for ttl in (10, 86401):
            with self.assertRaises(ValueError):
                identity.agent_jwt(self.owner, self.cert, ttl=ttl)
        with self.assertRaises(ValueError):  # a certificate from another owner
            identity.agent_jwt(Key.generate(), self.cert)

    def test_never_past_the_certificate(self):
        _, short = identity.create_agent(self.owner, "brief", days=1)
        tok = identity.agent_jwt(self.owner, short, ttl=3600, now=datetime.now(timezone.utc) + timedelta(hours=23, minutes=30))
        claims = json.loads(unb64u(tok.split(".")[1]))
        self.assertLessEqual(claims["exp"], int(datetime.fromisoformat(short["expires_at"].replace("Z", "+00:00")).timestamp()))

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_standard_library_checks_it(self):
        """node:crypto, knowing nothing of Verfy, checks the EdDSA signature with the owner's JWK."""
        tok = identity.agent_jwt(self.owner, self.cert, ttl=600)
        script = ("const c=require('crypto');const [t,k]=process.argv.slice(1);const [h,p,s]=t.split('.');"
                  "const key=c.createPublicKey({key:JSON.parse(k),format:'jwk'});"
                  "process.stdout.write(String(c.verify(null,Buffer.from(h+'.'+p),key,Buffer.from(s,'base64url'))))")
        jwk = {k: v for k, v in identity.jwk(self.owner.public).items() if k in ("kty", "crv", "x")}
        out = subprocess.run(["node", "-e", script, tok, json.dumps(jwk)], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout, "true", out.stderr)


def signed_checkpoint(log: Key, origin: str, size: int, root: bytes) -> tuple[str, str]:
    body = f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n"
    kid = cosign.key_id(origin, cosign.ED25519, log.public)
    sig = base64.b64encode(kid + ed25519.sign(log.secret, body.encode())).decode()
    return body + "\n" + f"— {origin} {sig}\n", cosign.vkey(origin, log.public, cosign.ED25519)


class Cosignatures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.log, self.me = Key.generate(), Key.generate()

    def tearDown(self):
        self.tmp.cleanup()

    def test_vkeys_with_a_plus_in_base64(self):
        for _ in range(200):
            k = Key.generate()
            v = cosign.vkey("w", k.public)
            if "+" in v.split("+", 2)[2]:
                self.assertEqual(cosign.parse_vkey(v)[3], k.public)
                return
        self.skipTest("no key with + in 200 tries")

    def test_cosign_and_check(self):
        root = bytes(range(32))
        note, log_vkey = signed_checkpoint(self.log, "verfy.test/log", 5, root)
        res = cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=note,
                                head={"tree_size": 5, "root_hash": root.hex()}, name="w1", timestamp=1796000000)
        self.assertTrue(Path(res["file"]).exists())
        ok = cosign.check_cosignature(res["note"], res["vkey"], now=1796000100)
        self.assertEqual((ok["ok"], ok["tree_size"], ok["time"]), (True, 5, 1796000000))
        self.assertFalse(cosign.check_cosignature(res["note"].replace("\n5\n", "\n6\n"), res["vkey"], now=1796000100)["ok"])
        self.assertFalse(cosign.check_cosignature(res["note"], cosign.vkey("w1", Key.generate().public), now=1796000100)["ok"])
        self.assertFalse(cosign.check_cosignature(res["note"], res["vkey"], now=1795000000)["ok"])  # dated in the future

    def test_refusals(self):
        root = bytes(range(32))
        note, log_vkey = signed_checkpoint(self.log, "verfy.test/log", 5, root)
        with self.assertRaises(cosign.CosignError):  # not the head that was checked
            cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=note, head={"tree_size": 4, "root_hash": root.hex()})
        with self.assertRaises(cosign.CosignError):  # not signed by the log
            cosign.cosign_log(home=self.home, key=self.me, log_vkey=cosign.vkey("verfy.test/log", Key.generate().public, cosign.ED25519),
                              checkpoint_note=note, head={"tree_size": 5, "root_hash": root.hex()})
        cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=note, head={"tree_size": 5, "root_hash": root.hex()})
        smaller, _ = signed_checkpoint(self.log, "verfy.test/log", 3, root)
        with self.assertRaises(cosign.CosignError):  # never a smaller tree than before
            cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=smaller, head={"tree_size": 3, "root_hash": root.hex()})
        fork, _ = signed_checkpoint(self.log, "verfy.test/log", 5, bytes(32))
        with self.assertRaisesRegex(cosign.CosignError, "forked"):
            cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=fork, head={"tree_size": 5, "root_hash": bytes(32).hex()})

    def test_cli_checks_a_cosigned_file(self):
        root = bytes(range(32))
        note, log_vkey = signed_checkpoint(self.log, "verfy.test/log", 2, root)
        res = cosign.cosign_log(home=self.home, key=self.me, log_vkey=log_vkey, checkpoint_note=note, head={"tree_size": 2, "root_hash": root.hex()})
        p = subprocess.run([sys.executable, "-m", "verfy", "log", "cosigned", res["file"], "--witness", res["vkey"]], capture_output=True, text=True, env=env())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("VERIFIED", p.stdout)


class Coverage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "projects"
        (self.root / "p").mkdir(parents=True)
        now = datetime.now(timezone.utc)
        self.t = lambda m: (now - timedelta(minutes=m)).isoformat().replace("+00:00", "Z")

    def tearDown(self):
        self.tmp.cleanup()

    def transcript(self, name, session, calls, minutes_ago=30):
        lines = [json.dumps({"type": "user", "sessionId": session, "timestamp": self.t(minutes_ago + 1), "message": {"content": "hi"}})]
        for i in range(calls):
            lines.append(json.dumps({"type": "assistant", "sessionId": session, "timestamp": self.t(minutes_ago - i * 0.01), "cwd": "/w",
                                     "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]}}))
        (self.root / "p" / name).write_text("\n".join(lines) + "\n", "utf-8")

    def receipts(self, session, n, minutes_ago=30):
        return [{"session": session, "issued_at": self.t(minutes_ago)} for _ in range(n)]

    def test_states(self):
        self.transcript("a.jsonl", "s-guarded", 3)
        self.transcript("b.jsonl", "s-off", 4)
        self.transcript("c.jsonl", "s-part", 5)
        self.transcript("d.jsonl", "s-old", 2, minutes_ago=600)  # before Verfy's first receipt here
        rep = coverage.report(coverage.claude_sessions(self.root, days=7), self.receipts("s-guarded", 3) + self.receipts("s-part", 2, 40))
        states = {r["session"]: r["state"] for r in rep["sessions"]}
        self.assertEqual(states, {"s-guarded": "guarded", "s-off": "unguarded", "s-part": "partial"})
        self.assertEqual((rep["calls"], rep["missed"], rep["before_verfy"]), (12, 7, 1))

    def test_cli(self):
        home = Path(self.tmp.name) / "home"
        home.mkdir()
        rec = Recorder("x", home=home)
        rec.record("a")
        self.transcript("a.jsonl", "s-off", 2, minutes_ago=-1)  # after Verfy's first receipt here
        p = subprocess.run([sys.executable, "-m", "verfy", "coverage", "--root", str(self.root)], capture_output=True, text=True, env=env(VERFY_HOME=str(home)))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("2 of them have no Verfy receipt", p.stdout)
        self.assertIn("unguarded", p.stdout)


def sign_statement(body: dict, key: Key) -> dict:
    unsigned = {**body, "v": "verfy.witness/1", "kid": witness.witness_kid(key.public)}
    return {**unsigned, "sig": b64u(ed25519.sign(key.secret, canonical_bytes(unsigned)))}


class SignedFacts(unittest.TestCase):
    def setUp(self):
        self.key = Key.generate()
        doc = {"issuer": "http://127.0.0.1", "format": "verfy.witness/1",
               "keys": [{"kid": witness.witness_kid(self.key.public), "alg": "Ed25519", "public": b64u(self.key.public), "status": "current"}]}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                raw = json.dumps(doc).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.site = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def run_facts(self, data):
        f = Path(self.tmp.name) / "facts.json"
        f.write_text(json.dumps(data), "utf-8")
        return subprocess.run([sys.executable, "-m", "verfy", "facts", "--file", str(f), "--site", self.site], capture_output=True, text=True, env=env())

    def test_signed_facts(self):
        facts = {"v": "verfy.facts/1", "server": "airtable", "ecosystem": "npm", "package": "airtable-mcp-server", "versions": [{"version": "1.0.0"}], "advisories": []}
        stmt = sign_statement({"type": "registry_facts", "server": "airtable", "facts_sha256": digest(facts), "issued_at": "2026-11-30T00:00:00Z"}, self.key)
        p = self.run_facts({**facts, "witness": stmt})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("VERIFIED", p.stdout)
        changed = {**facts, "advisories": [{"id": "X"}], "witness": stmt}
        p = self.run_facts(changed)
        self.assertEqual(p.returncode, 1)
        self.assertIn("changed after Verfy signed them", p.stdout)
        other = sign_statement({"type": "registry_facts", "server": "airtable", "facts_sha256": digest(facts), "issued_at": "x"}, Key.generate())
        self.assertIn("no published key", self.run_facts({**facts, "witness": other}).stdout)
        self.assertIn("no witness statement", self.run_facts(facts).stdout)


class ComplianceMappings(unittest.TestCase):
    def test_new_frameworks(self):
        self.assertEqual(evidence.names("nist-ai-rmf,owasp-asi"), ["nist-ai-rmf", "owasp-asi"])
        self.assertIn("nist-ai-rmf", evidence.names("all"))
        ids = [c[0] for c in evidence.FRAMEWORKS["owasp-asi"]["controls"]]
        self.assertTrue(all(i.startswith("ASI") for i in ids))


if __name__ == "__main__":
    unittest.main()
