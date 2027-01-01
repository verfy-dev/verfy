"""Tests for receipts exported as SCITT signed statements (COSE_Sign1).
Run from verfy-cli/: ``python -m unittest discover -s tests``."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from verfy import scitt  # noqa: E402
from verfy.policy import load_policy  # noqa: E402
from verfy.precheck import check  # noqa: E402
from verfy.receipts import Key, Ledger, b64u, read_ledger, receipt_hash  # noqa: E402

from test_lock_hook_team import run_cli  # noqa: E402


class Cbor(unittest.TestCase):
    def test_rfc8949_vectors(self):
        # RFC 8949 Appendix A
        for value, hexed in [(0, "00"), (23, "17"), (24, "1818"), (100, "1864"), (1000, "1903e8"), (1000000, "1a000f4240"),
                             (-1, "20"), (-1000, "3903e7"), ("a", "6161"), ("ü", "62c3bc"), (b"\x01\x02\x03\x04", "4401020304"),
                             ([1, 2, 3], "83010203"), ({1: 2, 3: 4}, "a201020304"), (True, "f5"), (None, "f6")]:
            self.assertEqual(scitt.cbor(value).hex(), hexed)
            self.assertEqual(scitt.uncbor(bytes.fromhex(hexed)), value)

    def test_map_keys_are_sorted_by_encoding(self):
        self.assertEqual(scitt.cbor({15: 0, 1: 0, -8: 0}).hex(), "a3" "0100" "0f00" "2700")

    def test_rejects_bad_input(self):
        for bad in ["", "1f", "5f", "9f", "18", "4401", "0000"]:
            with self.assertRaises(scitt.CoseError):
                scitt.uncbor(bytes.fromhex(bad))


class Statements(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.home = Path(d.name)
        self.key = Key.generate()
        self.key.save(self.home / "key.json")
        led = Ledger(self.home / "ledger.jsonl", self.key)
        pol = load_policy({})
        for cmd in ("npm test", "rm -rf ~"):
            act = {"server": "s", "tool": "Bash", "arguments": {"command": cmd}}
            led.append(agent="a", session="s", action=act, decision=check(act, pol), outcome={"status": "ok", "result_sha256": None}, policy_sha256="sha256:0")
        self.receipts = read_ledger(self.home / "ledger.jsonl")

    def test_round_trip(self):
        r = self.receipts[1]
        data = scitt.export_statement(r, self.key, issuer="https://verfy.example/devices/1")
        self.assertEqual(data[0], 0xD2)  # CBOR tag 18: COSE_Sign1
        res = scitt.verify_statement(data, self.key.public)
        self.assertEqual(res["receipt"], r)
        self.assertEqual(res["subject"], receipt_hash(r))
        self.assertEqual(res["issuer"], "https://verfy.example/devices/1")
        hdr = scitt.uncbor(scitt.uncbor(data).value[0])
        self.assertEqual(hdr[1], -8)
        self.assertEqual(hdr[15][2], receipt_hash(r))

    def test_any_change_fails(self):
        data = scitt.export_statement(self.receipts[1], self.key)
        payload = scitt.uncbor(data).value[2]
        edited = data.replace(payload, payload.replace(b'"deny"', b'"allo"'))
        self.assertNotEqual(edited, data)
        with self.assertRaises(scitt.CoseError):
            scitt.verify_statement(edited, self.key.public)
        with self.assertRaises(scitt.CoseError):
            scitt.verify_statement(data, Key.generate().public)
        flipped = bytearray(data)
        flipped[-1] ^= 1
        with self.assertRaises(scitt.CoseError):
            scitt.verify_statement(bytes(flipped), self.key.public)

    def test_refuses_a_receipt_signed_by_another_key(self):
        with self.assertRaises(scitt.CoseError):
            scitt.export_statement(self.receipts[0], Key.generate())

    def test_cli_export_and_verify(self):
        out = self.home / "statements"
        key, led = str(self.home / "key.json"), str(self.home / "ledger.jsonl")
        code, text, _ = run_cli(self.home, "scitt", "export", "--out", str(out), "--key", key, "--ledger", led)
        self.assertEqual(code, 0, text)
        files = sorted(str(p) for p in out.glob("*.cose"))
        self.assertEqual(len(files), 2)
        code, text, _ = run_cli(self.home, "scitt", "verify", *files, "--pub", key)
        self.assertEqual(code, 0, text)
        self.assertEqual(text.count("VERIFIED"), 2)
        data = Path(files[0]).read_bytes()
        Path(files[0]).write_bytes(data[:-1] + bytes([data[-1] ^ 1]))  # always a different byte
        self.assertEqual(run_cli(self.home, "scitt", "verify", *files, "--pub", key)[0], 1)


class Documents(unittest.TestCase):
    """A guarantee, a certificate and a loss record inside a SCITT statement (0.84.0)."""

    def setUp(self):
        import json
        self.agent, self.shop = Key.generate(), Key.generate()
        from verfy.guarantee import sign
        self.docs = [sign({"v": v, "id": "x_1", "amount": 5}, self.agent) for v in ("verfy.guarantee/1", "verfy.coverage/1", "verfy.loss/1")]
        self.json = json

    def test_a_shop_registers_what_it_was_shown(self):
        for doc in self.docs:
            data = scitt.export_document(doc, self.shop, signer=self.agent.public, issuer="https://shop.example")
            got = scitt.verify_document(data, self.shop.public, signer=self.agent.public)
            self.assertEqual((got["document"], got["issuer"]), (doc, "https://shop.example"))
            for keys in ((self.agent.public, self.agent.public), (self.shop.public, self.shop.public), (self.shop.public, None)):
                with self.assertRaises(scitt.CoseError):
                    scitt.verify_document(data, keys[0], signer=keys[1])
        self.assertEqual(scitt.verify_document(scitt.export_document(doc, self.agent), self.agent.public)["document"], doc)

    def test_nothing_false_goes_in_or_comes_out(self):
        doc = self.docs[0]
        for bad in ({**doc, "amount": 6}, {**doc, "v": "verfy.receipt/1"}, [], None):
            with self.assertRaises(scitt.CoseError):
                scitt.export_document(bad, self.agent)
        with self.assertRaises(scitt.CoseError):
            scitt.export_document(doc, self.agent, issuer="")
        data = scitt.export_document(doc, self.agent)
        for i in range(0, len(data), 7):
            changed = bytearray(data)
            changed[i] ^= 1
            with self.assertRaises(scitt.CoseError):
                scitt.verify_document(bytes(changed), self.agent.public)
        with self.assertRaises(scitt.CoseError):  # a receipt's check does not take it for a receipt
            scitt.verify_statement(data, self.agent.public)

    def test_the_commands(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self.agent.save(td / "key.json")
            self.shop.save(td / "shop.json")
            (td / "g.json").write_text(self.json.dumps(self.docs[0]), "utf-8")
            pub = b64u(self.agent.public)
            code, out = run_cli(td, "scitt", "export", "--document", str(td / "g.json"), "--signer", pub, "--key", str(td / "shop.json"), "--out", str(td / "g.cose"))[:2]
            self.assertEqual(code, 0, out)
            code, out = run_cli(td, "scitt", "verify", str(td / "g.cose"), "--document", "--signer", pub, "--key", str(td / "shop.json"))[:2]
            self.assertEqual(code, 0, out)
            self.assertIn("verfy.guarantee/1 x_1", out)
            self.assertEqual(run_cli(td, "scitt", "verify", str(td / "g.cose"), "--document", "--key", str(td / "shop.json"))[0], 1)
            self.assertEqual(run_cli(td, "scitt", "export", "--document", str(td / "g.json"), "--key", str(td / "shop.json"), "--out", str(td / "h.cose"))[0], 1)


if __name__ == "__main__":
    unittest.main()
