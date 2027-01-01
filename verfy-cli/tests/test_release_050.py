"""0.50.0: Verfy Passport (a W3C Verifiable Credential with an eddsa-jcs-2022 proof) and task mandates (the owner's
signed hand-over to one agent key, with a budget that only goes down the chain)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import identity, limits, passport  # noqa: E402
from verfy.identity import _unb58  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import Key  # noqa: E402

# W3C vc-di-eddsa (Recommendation, May 2025), Appendix B.3, Examples 29 to 39
W3C = {
    "secret": "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq",
    "unsecured": {
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33", "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential", "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678", "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {"id": "did:example:abcdefgh", "alumniOf": "The School of Examples"}},
    "created": "2023-02-24T23:36:38Z",
    "method": "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
    "proofValue": "z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX",
}


class Home(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)})
        self.env.start()
        self.owner = Key.generate()
        self.owner.save(self.home / "key.json")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def agent(self, name: str) -> Key:
        k, cert = identity.create_agent(self.owner, name)
        folder = self.home / "agents" / name
        folder.mkdir(parents=True)
        k.save(folder / "key.json")
        identity.save_json(folder / "cert.json", cert)
        return k


class W3CVector(unittest.TestCase):
    def test_our_proof_is_the_w3c_one(self):
        key = Key(_unb58(W3C["secret"][1:])[2:])
        self.assertEqual(passport.method_of(key.public), W3C["method"])
        signed = passport.sign(W3C["unsecured"], key, created=W3C["created"])
        self.assertEqual(signed["proof"]["proofValue"], W3C["proofValue"])
        self.assertEqual(signed["proof"]["@context"], W3C["unsecured"]["@context"])
        self.assertTrue(passport.verify(signed)["ok"])

    def test_the_w3c_credential_checks_out_and_a_change_does_not(self):
        doc = {**W3C["unsecured"], "proof": {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": W3C["created"],
                                             "verificationMethod": W3C["method"], "proofPurpose": "assertionMethod",
                                             "@context": W3C["unsecured"]["@context"], "proofValue": W3C["proofValue"]}}
        self.assertEqual(passport.verify(doc), {"ok": True, "signer": W3C["method"].split("#")[0], "problems": []})
        bad = json.loads(json.dumps(doc))
        bad["credentialSubject"]["alumniOf"] = "Another School"
        self.assertFalse(passport.verify(bad)["ok"])
        bad = json.loads(json.dumps(doc))
        bad["proof"]["cryptosuite"] = "eddsa-rdfc-2022"
        self.assertFalse(passport.verify(bad)["ok"])
        bad = json.loads(json.dumps(doc))
        bad["@context"] = ["https://www.w3.org/ns/credentials/v2"]
        self.assertFalse(passport.verify(bad)["ok"])


class Passports(Home):
    def test_issue_and_check(self):
        a = self.agent("ops")
        vc = passport.issue(self.owner, "ops", a.public, owner_name="Ops team", model="claude-opus-5-5", tools=["db/*"], kinds=["sql"],
                            days=30, attestations=passport.facts(self.home, "ops"))
        self.assertEqual(vc["type"], ["VerifiableCredential", "VerfyAgentPassport"])
        self.assertEqual(vc["credentialSubject"]["id"], identity.did_key(a.public))
        self.assertEqual(vc["issuer"], identity.did_key(self.owner.public))
        self.assertIn("verfy-version", [x["type"] for x in vc["credentialSubject"]["attestations"]])
        res = passport.check(vc, issuer=identity.did_key(self.owner.public))
        self.assertTrue(res["ok"], res)
        self.assertFalse(passport.check(vc, issuer=identity.did_key(a.public))["ok"])
        self.assertIn("expired", " ".join(passport.check(vc, at="2099-01-01T00:00:00Z")["problems"]))
        bad = json.loads(json.dumps(vc))
        bad["credentialSubject"]["capabilities"]["tools"] = ["*"]
        self.assertFalse(passport.check(bad)["ok"])
        with self.assertRaises(ValueError):
            passport.issue(self.owner, "ops", a.public, days=366)

    def test_revocation_is_the_issuers_own(self):
        a = self.agent("ops")
        vc = passport.issue(self.owner, "ops", a.public)
        rl = passport.revocation_list(self.owner, [vc["id"]])
        self.assertEqual(passport.check(vc, revocations=rl)["problems"], ["revoked by its issuer"])
        forged = passport.revocation_list(Key.generate(), [])  # someone else's list cannot vouch for it
        self.assertIn("not one this passport's issuer signed", " ".join(passport.check(vc, revocations=forged)["problems"]))
        later = passport.revocation_list(self.owner, ["urn:uuid:other"], previous=rl)
        self.assertEqual(passport.check(vc, revocations=later)["problems"], ["revoked by its issuer"])

    def test_a_receipt_signed_by_another_key_shows(self):
        from verfy.recorder import Recorder
        a = self.agent("ops")
        vc = passport.issue(self.owner, "ops", a.public)
        rec = Recorder("ops", home=self.home, key=self.home / "agents" / "ops" / "key.json", upload="off")
        rec.record("read_file", args={"path": "a"})
        imposter = Recorder("ops", home=self.home, upload="off")  # the same name, the machine's key
        imposter.record("read_file", args={"path": "b"})
        # a receipt under the agent's name, signed by another key, put into the agent's ledger
        with open(rec.ledger_path, "a", encoding="utf-8") as f:
            f.write(imposter.ledger_path.read_text("utf-8").splitlines()[-1] + "\n")
        from verfy.receipts import read_ledger
        res = passport.check_ledger(vc, read_ledger(rec.ledger_path))
        self.assertFalse(res["ok"])
        self.assertIn("signed by another key", res["problems"][0])

    def test_cli(self):
        from verfy.cli import main
        self.agent("ops")
        with mock.patch("verfy.cli029._person", return_value=True), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["passport", "issue", "ops", "--model", "m", "--tool", "db/*"]), 0)
        path = self.home / "passports" / "ops.json"
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["passport", "verify", str(path)]), 0)
        self.assertIn("VALID", out.getvalue())
        with mock.patch("verfy.cli029._person", return_value=True), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["passport", "revoke", "ops"]), 0)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["passport", "verify", str(path)]), 1)
        with mock.patch("verfy.cli029._person", return_value=True), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["passport", "issue", "ghost"]), 2)  # no agent key of that name


class Mandates(Home):
    def recorder(self, name: str, m: dict, **kw):
        from verfy.recorder import Recorder
        return Recorder(name, home=self.home, key=self.home / "agents" / name / "key.json", delegation=m, upload="off", policy_rules=False, **kw)

    def test_budget_ask_over_and_kinds(self):
        from verfy.recorder import ActionDenied
        a = self.agent("buyer")
        m = identity.mandate(self.owner, to_public=a.public, to_agent="buyer", task="Rent one server for the demo", budget=500,
                             currency="USD", ask_over=300, deny_kinds=["file_delete"], minutes=60)
        rec = self.recorder("buyer", m)
        self.assertEqual(rec.guard("pay", kind="payment", args={"currency": "USD", "amount": 100})["verdict"], "allow")
        with self.assertRaises(ActionDenied) as e:
            rec.guard("pay", kind="payment", args={"currency": "USD", "amount": 350})  # over 300: asks, and nobody is there to say yes
        self.assertIn("asks a person", str(e.exception))
        self.assertEqual(rec.guard("pay", kind="payment", args={"currency": "USD", "amount": 250})["verdict"], "allow")  # 350 in all
        with self.assertRaises(ActionDenied) as e:
            rec.guard("pay", kind="payment", args={"currency": "USD", "amount": 200})  # 550 in all, over the budget
        self.assertIn("budget", str(e.exception))
        with self.assertRaises(ActionDenied):
            rec.guard("delete_snapshot", kind="file_delete", args={})
        # a second recorder for the same mandate on this machine spends from the same budget
        rec2 = self.recorder("buyer", m)
        with self.assertRaises(ActionDenied):
            rec2.guard("pay", kind="payment", args={"currency": "USD", "amount": 160})
        self.assertEqual(rec2.guard("pay", kind="payment", args={"currency": "USD", "amount": 150})["verdict"], "allow")  # exactly 500

    def test_another_agent_cannot_take_it(self):
        from verfy.recorder import RecordError
        a, b = self.agent("buyer"), self.agent("other")
        m = identity.mandate(self.owner, to_public=a.public, to_agent="buyer", task="Rent one server for the demo")
        with self.assertRaises(RecordError):
            self.recorder("other", m)
        with self.assertRaises(RecordError):
            self.recorder("other", {**m, "to_agent": "other"})

    def test_revoked_at_the_next_action(self):
        from verfy.recorder import ActionDenied
        a = self.agent("buyer")
        m = identity.mandate(self.owner, to_public=a.public, to_agent="buyer", task="Rent one server for the demo")
        rec = self.recorder("buyer", m)
        self.assertEqual(rec.guard("list_servers", args={})["verdict"], "allow")
        identity.save_json(self.home / "mandates" / "revoked.json", identity.revoke_mandates(self.owner, [m["id"]]))
        with self.assertRaises(ActionDenied) as e:
            rec.guard("list_servers", args={})
        self.assertEqual(e.exception.findings[0]["rule"], "VFY-DLG-002")
        # a list someone else signed revokes nothing
        identity.save_json(self.home / "mandates" / "revoked.json", identity.revoke_mandates(Key.generate(), [m["id"]]))
        self.assertEqual(rec.guard("list_servers", args={})["verdict"], "allow")

    def test_the_chain_only_narrows(self):
        a, b = self.agent("buyer"), self.agent("helper")
        m = identity.mandate(self.owner, to_public=a.public, to_agent="buyer", task="Rent one server for the demo", budget=500, currency="USD",
                             deny_kinds=["file_delete"], minutes=120)
        child = identity.delegate(a, to_public=b.public, to_agent="helper", minutes=600, parent_delegation=m)
        self.assertEqual(child["mandate"], m["mandate"])
        self.assertLessEqual(child["expires_at"], m["expires_at"])
        self.assertTrue(identity.verify_chain([m, child], owner_public=self.owner.public)["ok"])
        wider = identity._sign({**{k: v for k, v in child.items() if k != "sig"}, "mandate": {**m["mandate"], "budget": 5000}}, a)
        self.assertIn("larger budget", " ".join(identity.verify_chain([m, wider])["problems"]))
        other_task = identity._sign({**{k: v for k, v in child.items() if k != "sig"}, "mandate": {**m["mandate"], "task": "Buy ten servers"}}, a)
        self.assertIn("keep the task", " ".join(identity.verify_chain([m, other_task])["problems"]))
        fewer = identity._sign({**{k: v for k, v in child.items() if k != "sig"}, "mandate": {**m["mandate"], "deny_kinds": []}}, a)
        self.assertIn("allows kinds", " ".join(identity.verify_chain([m, fewer])["problems"]))
        self.assertIn("not by the owner's key", " ".join(identity.verify_chain([m, child], owner_public=a.public)["problems"]))
        revoked = identity.revoked_ids(identity.revoke_mandates(self.owner, [m["id"]]))
        self.assertEqual(len(identity.verify_chain([m, child], revoked=revoked)["problems"]), 2)

    def test_limits(self):
        with self.assertRaises(limits.RuleError):
            limits.normalize({"kind": "payment", "total": 5, "currency": "USD", "then": "deny"})
        r = limits.normalize({"id": "b", "kind": "payment", "amount": "amount", "total": 10, "currency": "USD", "then": "deny"})
        t = limits.Totals(self.home / "limits.json")
        res = t.decide(lambda tot: (limits.evaluate([r], action="pay", system="", kind="payment", args={"currency": "USD", "amount": 6}, spent=tot, agent="x"), {"life|b": 6.0}))
        self.assertEqual(res["verdict"], "allow")
        data = json.loads((self.home / "limits.json").read_text("utf-8"))
        data["date"] = "2000-01-01"  # another day: daily totals start over, the budget does not
        (self.home / "limits.json").write_text(json.dumps(data), "utf-8")
        self.assertEqual(t.current(), {"life|b": 6.0})
        self.assertEqual(limits.evaluate([r], action="pay", system="", kind="payment", args={"currency": "USD", "amount": 5}, spent=t.current(), agent="y")["verdict"], "deny")

    def test_cli(self):
        from verfy.cli import main
        self.agent("buyer")
        out = io.StringIO()
        with mock.patch("verfy.cli029._person", return_value=True), redirect_stdout(out):
            self.assertEqual(main(["mandate", "issue", "buyer", "--task", "Rent one server", "--budget", "500", "--currency", "USD",
                                   "--ask-over", "300", "--deny-kind", "file_delete", "--for", "2h"]), 0)
        files = list((self.home / "mandates").glob("mnd_*.json"))
        self.assertEqual(len(files), 1)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["mandate", "verify", str(files[0]), "--owner", identity.did_key(self.owner.public)]), 0)
            self.assertEqual(main(["mandate", "verify", str(files[0]), "--owner", identity.did_key(Key.generate().public)]), 1)
        mid = json.loads(files[0].read_text("utf-8"))["id"]
        with mock.patch("verfy.cli029._person", return_value=True), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["mandate", "revoke", mid]), 0)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["mandate", "verify", str(files[0])]), 1)
            main(["mandate", "list"])
        self.assertIn("revoked", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["mandate", "check", str(files[0])]), 2)  # check needs --amount


class PersonOnly(unittest.TestCase):
    def test_agents_cannot_issue_or_revoke(self):
        pol = {"home": "/home/you", "workspace": "/home/you/project"}
        for cmd in ("verfy passport issue ops", "verfy passport revoke ops", "verfy mandate issue buyer --task x",
                    "verfy mandate revoke mnd_1"):
            d = check({"tool": "Bash", "arguments": {"command": cmd}}, pol)
            self.assertEqual((d["verdict"], d["findings"][0]["rule"]), ("deny", "VFY-SELF-003"), cmd)
        for cmd in ("verfy passport verify p.json", "verfy mandate verify m.json", "verfy mandate list", "verfy passport show ops"):
            self.assertEqual(check({"tool": "Bash", "arguments": {"command": cmd}}, pol)["verdict"], "allow", cmd)


if __name__ == "__main__":
    unittest.main()
