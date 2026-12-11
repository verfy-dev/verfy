"""0.61.0: tests for modules the coverage report showed as least tested (dispute, exchange, selfverify)."""

import base64
import hashlib
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verfy import dispute, exchange, selfverify  # noqa: E402
from verfy.receipts import Key, build_receipt, receipt_hash, sign_receipt  # noqa: E402


def ledger(key, decisions, outcomes=None):
    out, prev = [], None
    for i, d in enumerate(decisions):
        body = build_receipt(seq=i, prev=prev, agent="t", session="s", action={"tool": "Bash", "arguments": {"command": "ls"}},
                             decision={"kind": "shell", "policy_sha256": "p" * 64, **d},
                             outcome=(outcomes or {}).get(i, {"status": "ok"}), policy_sha256="p" * 64)
        r = sign_receipt(body, key)
        prev = receipt_hash(r)
        out.append(r)
    return out


class Dispute(unittest.TestCase):
    def setUp(self):
        self.key = Key.generate()

    def test_each_finding(self):
        cases = [({"verdict": "deny", "rules": ["VFY-SH-001"]}, "blocked"), ({"verdict": "allow", "breakglass": "2026-12-11T10:00Z/1h"}, "emergency_access"),
                 ({"verdict": "allow", "would": "deny"}, "observe_mode"), ({"verdict": "allow", "approved_by": "ada"}, "person_approved"),
                 ({"verdict": "ask"}, "asked_not_approved"), ({"verdict": "allow"}, "policy_allowed")]
        for d, want in cases:
            self.assertEqual(dispute.finding({"decision": d, "outcome": {}}, True), want, d)
        self.assertEqual(dispute.finding({"decision": {"verdict": "allow"}, "outcome": {"status": "declined"}}, True), "blocked")
        self.assertEqual(dispute.finding({"decision": {"verdict": "allow"}}, False), "chain_broken")

    def test_open_and_verify(self):
        rs = ledger(self.key, [{"verdict": "allow"}, {"verdict": "allow", "approved_by": "ada", "rules": ["VFY-FS-002"], "breakglass": "w"}])
        doc = dispute.open_dispute(rs, 1, "The agent deleted the wrong folder.", self.key, opened_by="ops")
        self.assertEqual(doc["finding"], "emergency_access")
        self.assertTrue(any("Approved by: ada" in f for f in doc["facts"]))
        self.assertTrue(dispute.verify_dispute(doc)["ok"])
        self.assertTrue(dispute.verify_dispute(doc, self.key.public)["ok"])

    def test_what_breaks_a_record(self):
        rs = ledger(self.key, [{"verdict": "allow"}])
        doc = dispute.open_dispute(rs, 0, "The agent sent mail it should not.", self.key)
        self.assertFalse(dispute.verify_dispute({"v": "other"})["ok"])
        self.assertEqual(dispute.verify_dispute({"v": dispute.VERSION})["problems"], ["no public key"])
        self.assertIn("the record's signature does not check out", dispute.verify_dispute({**doc, "claim": "changed after signing"})["problems"])
        self.assertIn("the record has no signature", dispute.verify_dispute({k: v for k, v in doc.items() if k != "sig"})["problems"])
        self.assertIn("signed by another key", dispute.verify_dispute(doc, Key.generate().public)["problems"])
        other = Key.generate()
        forged = dict(doc, finding="blocked")
        body = {k: v for k, v in forged.items() if k != "sig"}
        from verfy import ed25519
        from verfy.canonical import canonical_bytes
        from verfy.receipts import b64u
        forged["sig"] = b64u(ed25519.sign(self.key.secret, canonical_bytes(body)))
        self.assertIn("the finding is not what the receipt shows", dispute.verify_dispute(forged)["problems"])
        self.assertTrue(other)

    def test_bad_input(self):
        rs = ledger(self.key, [{"verdict": "allow"}])
        with self.assertRaises(ValueError):
            dispute.open_dispute(rs, 0, "short", self.key)
        with self.assertRaises(ValueError):
            dispute.open_dispute(rs, 9, "There is no such receipt here.", self.key)


class Exchange(unittest.TestCase):
    def test_search_and_show_check_each_passport(self):
        listing = {"slug": "pdf-agent", "passport": None, "price": {"model": "per_task", "amount": 5, "currency": "USD"}}
        with mock.patch.object(exchange, "_get", side_effect=[{"listings": [listing, "junk"]}, {"listing": listing}]) as get:
            found = exchange.search(capability="pdf")
            self.assertEqual(len(found), 1)
            self.assertIn("check", found[0])
            self.assertIn("capability=pdf", get.call_args_list[0].args[0])
            one = exchange.show("pdf-agent")
            self.assertIn("check", one)

    def test_bad_addresses(self):
        with self.assertRaises(ValueError):
            exchange.search(capability="Bad Cap!")
        with self.assertRaises(ValueError):
            exchange.show("X")
        with mock.patch.object(exchange, "_get", return_value={"listing": None}), self.assertRaises(ValueError):
            exchange.show("pdf-agent")
        with self.assertRaises(ValueError):
            exchange._get("http://example.com/api")

    def test_words(self):
        self.assertEqual(exchange.price({"model": "per_task", "amount": 5, "currency": "USD"}), "5 USD per task")
        self.assertEqual(exchange.price({"model": "per_hour", "amount": 2.5, "currency": "EUR"}), "2.5 EUR per hour")
        self.assertEqual(exchange.price({"model": "quote"}), "price on request")
        self.assertEqual(exchange.price(None), "price on request")
        self.assertEqual(exchange.record_text({"requests": 4, "completed": 3, "disputed": 1, "ratings": 2, "rating_avg": 4.5}),
                         "3 of 4 completed, 1 disputed, rated 4.5/5 by 2")
        self.assertEqual(exchange.record_text({}), "no tasks taken yet")


def wheel(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        rec = "".join(f"{p},{selfverify.record_hash(b)},{len(b)}\n" for p, b in files.items())
        for p, b in files.items():
            z.writestr(p, b)
        z.writestr("verfy-9.9.9.dist-info/RECORD", rec)
    return buf.getvalue()


class SelfVerify(unittest.TestCase):
    FILES = {"verfy/__init__.py": b"x = 1\n", "verfy/cli.py": b"print()\n"}

    def fake(self, blob, digest=None, prov=None):
        meta = {"urls": [{"packagetype": "bdist_wheel", "url": "https://files/w.whl", "filename": "verfy-9.9.9-py3-none-any.whl",
                          "digests": {"sha256": digest or hashlib.sha256(blob).hexdigest()}}]}

        def get(url, accept=None):
            if url.endswith("/json"):
                return json.dumps(meta).encode()
            if url.endswith(".whl"):
                return blob
            if prov is None:
                raise OSError("404")
            return json.dumps(prov).encode()
        return get

    def record(self):
        return {p: selfverify.record_hash(b) for p, b in self.FILES.items()}

    def test_a_good_install(self):
        blob = wheel(self.FILES)
        stmt = base64.b64encode(json.dumps({"subject": [{"name": "verfy-9.9.9-py3-none-any.whl", "digest": {"sha256": hashlib.sha256(blob).hexdigest()}}]}).encode()).decode()
        prov = {"attestation_bundles": [{"publisher": {"kind": "GitHub", "repository": selfverify.REPOSITORY, "workflow": selfverify.WORKFLOW},
                                         "attestations": [{"envelope": {"statement": stmt}, "verification_material": {"transparency_entries": [{"logIndex": 42}]}}]}]}
        r = selfverify.check("9.9.9", self.record(), dict(self.FILES), get=self.fake(blob, prov=prov))
        self.assertTrue(r["ok"], r["rows"])
        self.assertIn("log index 42", r["rows"][-1][1])

    def test_what_fails(self):
        self.assertFalse(selfverify.check("9.9.9", {}, {})["ok"])
        blob = wheel(self.FILES)
        changed = dict(self.FILES, **{"verfy/cli.py": b"evil\n"})
        r = selfverify.check("9.9.9", self.record(), changed, get=self.fake(blob))
        self.assertFalse(r["ok"])
        self.assertIn("changed after install", r["rows"][0][1])
        self.assertIn("no provenance", r["rows"][-1][1])
        r = selfverify.check("9.9.9", self.record(), dict(self.FILES), get=self.fake(blob, digest="0" * 64, prov={"attestation_bundles": []}))
        self.assertIn("but PyPI lists", r["rows"][1][1])
        self.assertIn("no attestation", r["rows"][-1][1])
        none = lambda url, accept=None: json.dumps({"urls": []}).encode()  # noqa: E731
        self.assertIn("no wheel", selfverify.check("9.9.9", self.record(), dict(self.FILES), get=none)["rows"][-1][1])

    def test_record_parsing(self):
        self.assertEqual(selfverify._record('"a b.py",sha256=x,3\nbad line\nc.py,md5=y,1\n'), {"a b.py": "sha256=x"})


if __name__ == "__main__":
    unittest.main()
