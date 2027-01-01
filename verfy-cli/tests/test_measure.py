"""verfy reconcile, history, loss, replay (0.84.0): what leaves this computer, what comes back, and what is kept."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from verfy import cli, guarantee, measure, recompute
from verfy.receipts import Key, Ledger, receipt_hash

FIXTURES = Path(__file__).with_name("fixtures")
POLICY = {"v": guarantee.POLICY, "window_days": 30, "needs_return": True, "shipping": "fault_only"}
ORDER = "gid://shopify/Order/1042"
LINE = "gid://shopify/LineItem/77"


def order(oid=ORDER):
    return {"id": oid, "currency": "usd", "paid": 6000, "shipping": 0, "created": "2026-12-01T00:00:00Z", "delivered": "2026-12-03T00:00:00Z", "shipped": True,
            "lines": {LINE: {"qty": 2, "total": 6000, "tax": 0}}}


def refund(rid, amount=3000, receipt=None, oid=ORDER, **over):
    return {"id": rid, "order": oid, "charge": None, "amount": amount, "currency": "usd", "status": "succeeded", "created": "2026-12-11T00:00:00Z", "receipt": receipt,
            "request": "gid://shopify/Return/5", "lines": [{"id": LINE, "qty": 1}], "body_sha256": "sha256:" + "0" * 64, **over}


def request(oid=ORDER):
    return {"id": "gid://shopify/Return/5", "order": oid, "lines": [{"id": LINE, "qty": 1}], "reason": "fault", "asked": "2026-12-10T00:00:00Z", "received": True}


class Cloud:
    """Stands in for Verfy Cloud: remembers what it was sent, and judges a refund above 3000 as too much."""

    def __init__(self):
        self.sent = []

    def __call__(self, method, url, body, headers):
        path = url.split("/api/v1", 1)[1]
        self.sent.append((path, json.loads(json.dumps(body))))
        if path == "/guarantee/reconcile":
            out, named = [], set()
            for b in body["bundles"]:
                for r in b["refunds"]:
                    named.add(r["receipt"])
                    loss = max(0, r["amount"] - 3000)
                    out.append({"kind": "over_refund" if loss else "match", "receipt": r["receipt"], "ref": r["id"], "order": r["order"], "currency": r["currency"], "paid": r["amount"],
                                "due_min": 3000, "due_max": 3000, "loss": loss, "owed": 0, "body_sha256": r["body_sha256"]})
            out += [{"kind": "not_executed", "receipt": i["id"], "ref": None, "order": i["order"], "currency": i["currency"], "paid": 0, "due_min": 0, "due_max": 0, "loss": 0, "owed": 0}
                    for i in body["intents"] if i["id"] not in named]
            return 200, {"engine": guarantee.ENGINE, "policy_sha256": guarantee.policy_digest(body["policy"]), "findings": out, "unjudged": []}
        if path == "/guarantee/history":
            return 200, {"id": "rec_" + f"{len(self.sent):016x}", "history": {**recompute.recompute(body["rows"], body.get("per_event_max")), "unjudged": body["unjudged"]}}
        return 500, {"title": "?"}

    def text(self):
        return json.dumps(self.sent)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.key = Key.generate()
        self.key.save(self.home / "key.json")
        (self.home / "team.json").write_text(json.dumps({"url": "https://cloud.example", "token": "atd_x", "kid": self.key.kid, "device_id": "d"}), "utf-8")
        self.cloud = Cloud()
        for p in (mock.patch.dict(os.environ, {"VERFY_HOME": str(self.home)}), mock.patch("verfy.team.http_transport", self.cloud), mock.patch("verfy.team.time.sleep")):
            p.start()
            self.addCleanup(p.stop)

    def pay(self, amount=3000, status="ok", oid=ORDER, issued=None):
        ledger = Ledger(self.home / "ledger.jsonl", self.key)
        call = {"agent": "refund-bot", "session": "s", "action": {"server": "shopify", "tool": "refund", "arguments": {"order": oid, "amount_minor": amount, "currency": "usd"}},
                "decision": {"verdict": "allow", "kind": "payment", "findings": []}, "policy_sha256": "none", "include_args": True}
        first = ledger.append(**call, outcome={"status": "pending", "result_sha256": None}, issued_at=issued)
        if status:
            ledger.append(**call, outcome={"status": status, "result_sha256": None, "of": first["id"]}, issued_at=issued)
        return first

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()


class TestRecompute(unittest.TestCase):
    def test_the_same_figures_as_verfy_cloud(self):
        for v in json.loads((FIXTURES / "history.json").read_text("utf-8")):
            with self.subTest(v["name"]):
                self.assertEqual(recompute.differences(v["history"], recompute.recompute(v["rows"], v.get("per_event_max"))), [])

    def test_the_table_of_the_plan(self):
        # payments without a mistake that show a fee is enough: fee, then the limit as 1, 2, 5 and 10 average payments
        for fee, row in ((0.003, (998, 1996, 4992, 9985)), (0.005, (598, 1197, 2995, 5990)), (0.01, (299, 598, 1497, 2995))):
            for times, n in zip((1, 2, 5, 10), row):
                self.assertLessEqual(recompute.upper_bound(0, n) * times, fee)
                self.assertGreater(recompute.upper_bound(0, n - 1) * times, fee)

    def test_one_changed_figure_is_seen(self):
        rows = [{"kind": "over_refund", "paid": 6000, "loss": 3000, "owed": 0}, {"kind": "match", "paid": 3000, "loss": 0, "owed": 0}]
        good = recompute.recompute(rows)
        self.assertEqual(recompute.differences(good, recompute.recompute(rows)), [])
        self.assertEqual(len(recompute.differences({**good, "lost": 2999}, recompute.recompute(rows))), 1)
        self.assertEqual(len(recompute.differences({k: v for k, v in good.items() if k != "errors"}, recompute.recompute(rows))), 1)


class TestWhatLeaves(Case):
    def test_no_real_id_is_sent_and_every_one_comes_back(self):
        r = self.pay()
        got = measure.reconcile([{"order": order(), "refunds": [refund("gid://shopify/Refund/9", receipt=r["id"])], "requests": [request()]}],
                                measure_receipts(self.home), POLICY, self.key, home=self.home, source="shopify")
        self.assertNotIn("shopify/", self.cloud.text().replace("gid://", ""), "an id of the shop left this computer")
        self.assertNotIn("1042", self.cloud.text())
        self.assertEqual((got["findings"][0]["ref"], got["findings"][0]["order"]), ("gid://shopify/Refund/9", ORDER))
        b = self.cloud.sent[0][1]["bundles"][0]
        self.assertEqual(b["refunds"][0]["order"], b["order"]["id"])
        self.assertEqual(b["refunds"][0]["request"], b["requests"][0]["id"])
        self.assertEqual([x["id"] for x in b["refunds"][0]["lines"]], list(b["order"]["lines"]))
        self.assertEqual(self.cloud.sent[0][1]["intents"][0]["order"], b["order"]["id"])

    def test_batches_send_each_receipt_once_with_its_refund(self):
        a, b, lost = self.pay(oid="o-1"), self.pay(oid="o-2"), self.pay(oid="o-3", status="error", issued="2026-12-12T00:00:00Z")
        old = self.pay(oid="o-4", status="error", issued="2026-01-01T00:00:00Z")
        bundles = [{"order": order("o-1"), "refunds": [refund("r1", receipt=a["id"], oid="o-1")], "requests": []},
                   {"order": order("o-2"), "refunds": [refund("r2", receipt=b["id"], oid="o-2"), refund("r3", receipt=a["id"], oid="o-2")], "requests": []}]
        with mock.patch.object(measure, "BUNDLES_MAX", 1):
            got = measure.reconcile(bundles, measure_receipts(self.home), POLICY, self.key, home=self.home, source="shopify", start=datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual([[i["id"] for i in body["intents"]] for _p, body in self.cloud.sent], [[a["id"]], [b["id"]], [lost["id"]]])
        self.assertEqual([f["kind"] for f in got["findings"]], ["match", "match", "match", "not_executed"])
        self.assertNotIn(old["id"], self.cloud.text())

    def test_a_payment_begun_a_moment_ago_is_not_called_lost(self):
        self.pay(status=None)
        got = measure.reconcile([], measure_receipts(self.home), POLICY, self.key, home=self.home, source="shopify")
        self.assertEqual(got["findings"], [])

    def test_a_receipt_with_a_wrong_signature_does_not_count(self):
        self.pay(issued="2026-12-12T00:00:00Z")
        rows = measure_receipts(self.home)
        rows[0]["action"]["args"]["amount_minor"] = 1
        self.assertEqual(measure.payment_receipts(rows, "shopify", self.key.public), {})
        self.assertEqual(measure.payment_receipts(measure_receipts(self.home), "stripe", self.key.public), {})

    def test_actions_from_a_file_are_masked_too(self):
        m = measure.Masks()
        got = measure._mask_action("purchase", {"id": "p9", "paid": 5, "facts": {"mandate": {"merchants": ["Book Shop"], "items": ["Secret Diary"], "currency": "usd", "max_total": 9, "expires": "2027-01-01T00:00:00Z", "spent_before": 0},
                                                "cart": {"merchant": "book shop", "items": ["Secret Diary"], "currency": "usd", "total": 5, "at": "2026-12-01T00:00:00Z"}}}, m)
        self.assertNotRegex(json.dumps(got), "(?i)book|diary|p9")
        self.assertEqual(got["facts"]["mandate"]["merchants"], [got["facts"]["cart"]["merchant"]])
        inv = {"id": "INV-7", "paid": 5, "facts": {"order": {"currency": "usd", "lines": {"sku-a": {"qty": 1, "unit": 5}}}, "received": {"sku-a": 1}, "invoice": {"currency": "usd", "lines": {"sku-a": {"qty": 1, "unit": 5}}, "tax": 0, "shipping": 0}, "extras_max": 0}}
        got = measure._mask_action("supplier_invoice", inv, m)
        self.assertNotRegex(json.dumps(got), "sku|INV")
        self.assertEqual(list(got["facts"]["received"]), list(got["facts"]["invoice"]["lines"]))

    def test_another_engine_or_policy_is_refused(self):
        with mock.patch("verfy.team.http_transport", lambda *_a: (200, {"engine": "x", "policy_sha256": "y", "findings": [], "unjudged": []})):
            with self.assertRaises(measure.MeasureError):
                measure.reconcile([{"order": order(), "refunds": [refund("r")], "requests": []}], [], POLICY, self.key, home=self.home, source="shopify", audit=True)

    def test_a_service_that_is_not_in_the_plan_is_said_plainly(self):
        from verfy.team import TeamError
        with mock.patch("verfy.team.http_transport", lambda *_a: (402, {"title": "Payment reconciliation is not in your organization's plan.", "detail": "What you already have stays readable."})):
            with self.assertRaisesRegex(TeamError, "^Payment reconciliation is not in your organization's plan. What you already have"):
                measure.reconcile([], [], POLICY, self.key, home=self.home, source="shopify", audit=True)


def measure_receipts(home):
    from verfy.receipts import read_ledger
    return read_ledger(home / "ledger.jsonl")


class FakeShop:
    api = "2026-10"
    bundles: list = []

    def __init__(self, shop, token_env):
        self.shop = shop

    def facts(self, start):
        return iter(self.bundles)


class TestCommands(Case):
    def setUp(self):
        super().setUp()
        self.policy = self.home / "refund-policy.json"
        self.policy.write_text(json.dumps(POLICY), "utf-8")
        self.bad = self.pay(6000)
        FakeShop.bundles = [{"order": order(), "refunds": [refund("gid://shopify/Refund/9", 6000, self.bad["id"])], "requests": [request()]},
                            {"order": order("gid://shopify/Order/7"), "refunds": [refund("gid://shopify/Refund/10", 3000, self.pay(oid="gid://shopify/Order/7")["id"], "gid://shopify/Order/7")], "requests": []}]
        p = mock.patch("verfy.providers.Shopify", FakeShop)
        p.start()
        self.addCleanup(p.stop)

    def reconcile(self, *more):
        return self.run_cli("reconcile", "shopify", "--shop", "my-shop", "--policy", str(self.policy), *more)

    def test_reconcile_history_loss_from_end_to_end(self):
        code, out, err = self.reconcile()
        self.assertEqual((code, err), (1, ""))
        self.assertIn("Wrong: 1 of 2", out)
        self.assertIn("gid://shopify/Refund/9  over refund: paid 60.00 USD, at most 30.00 USD was due", out)
        path, report = measure.load_report(self.home, None)
        self.assertTrue(guarantee.signed_by(report, self.key.public))

        code, out, _ = self.run_cli("history")
        self.assertEqual(code, 0)
        self.assertIn("comes out the same", out)
        self.assertEqual(self.run_cli("history", "--list")[1].count("rec_"), 1)

        code, out, _ = self.run_cli("loss", "confirm", "gid://shopify/Refund/9")
        self.assertEqual(code, 0, out)
        (rec,) = measure.losses(self.home).values()
        self.assertEqual((rec["state"], rec["loss"], rec["receipt"], rec["source"]["ref"]), ("confirmed", 3000, self.bad["id"], "gid://shopify/Refund/9"))
        self.assertEqual(rec["receipt_sha256"], receipt_hash(self.bad))
        self.assertEqual(guarantee.loss_problems(rec, self.key.public), [])
        self.assertEqual(self.run_cli("loss", "confirm", "gid://shopify/Refund/9")[0], 2)  # once
        self.assertEqual(self.run_cli("loss", "confirm", "gid://shopify/Refund/10")[0], 2)  # nothing was lost
        self.assertEqual(self.run_cli("loss", "recovered", rec["id"], "--amount", "30.00")[0], 2)  # by whom?
        self.assertEqual(self.run_cli("loss", "recovered", rec["id"], "--amount", "30.00", "--by", "Dana")[0], 0)
        self.assertEqual(measure.losses(self.home)[rec["id"]]["state"], "recovered")
        self.assertEqual(len((self.home / "guarantee" / "losses.jsonl").read_text("utf-8").splitlines()), 2)  # nothing is changed, one is added

    def test_a_changed_report_is_seen(self):
        self.reconcile()
        path, report = measure.load_report(self.home, None)
        report["history"]["usd"]["errors"] = 0
        path.write_text(json.dumps(report), "utf-8")
        self.assertEqual(self.run_cli("history")[0], 1)
        measure.save_report(self.home, {k: v for k, v in report.items() if k not in ("v", "sig", "kid")}, self.key)  # signed again, and still wrong
        code, out, _ = self.run_cli("history")
        self.assertEqual(code, 1)
        self.assertIn("do NOT come out the same", out)

    def test_the_export_holds_no_id_and_checks_itself_elsewhere(self):
        self.reconcile()
        out = self.home / "for the underwriter"
        self.assertEqual(self.run_cli("history", "--export", str(out))[0], 0)
        self.assertNotIn("shopify/", "".join(p.read_text("utf-8") for p in out.iterdir() if p.suffix != ".py"))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        run = subprocess.run([sys.executable, "-I", str(out / "recompute.py"), str(out)], capture_output=True, text=True, env=env, cwd=self.home, check=False)
        self.assertEqual((run.returncode, run.stderr), (0, ""), run.stdout)
        self.assertIn("every figure comes out the same", run.stdout)
        text = (out / "payments.jsonl").read_text("utf-8")
        (out / "payments.jsonl").write_text(text.replace('"loss": 3000', '"loss": 1'), "utf-8")
        run = subprocess.run([sys.executable, "-I", str(out / "recompute.py"), str(out)], capture_output=True, text=True, env=env, cwd=self.home, check=False)
        self.assertEqual(run.returncode, 1)
        self.assertIn("DIFFERS", run.stdout)

    def test_only_the_refunds_the_agent_made_are_counted(self):
        listed = self.home / "agent.txt"
        listed.write_text("gid://shopify/Refund/10\n", "utf-8")
        code, out, _ = self.reconcile("--audit", "--only", str(listed))
        self.assertEqual(code, 0)
        self.assertIn("Wrong: 0 of 1", out)
        self.assertEqual(self.cloud.sent[0][1]["intents"], [])

    def test_what_is_missing_is_said(self):
        self.assertIn("--shop", self.run_cli("reconcile", "shopify", "--policy", str(self.policy))[2])
        self.assertIn("--policy", self.run_cli("reconcile", "shopify", "--shop", "x")[2])
        self.assertIn("--orders", self.run_cli("reconcile", "stripe", "--policy", str(self.policy))[2])
        self.assertIn("window_days", self.reconcile_with({**POLICY, "window_days": -1})[2])

    def reconcile_with(self, policy):
        self.policy.write_text(json.dumps(policy), "utf-8")
        return self.reconcile()

    def test_a_person_confirms_what_a_rule_cannot(self):
        self.reconcile()
        _, report = measure.load_report(self.home, None)
        f = report["findings"][1]
        f["maybe"] = {"kind": "not_returned", "loss": 3000, "missing": "return"}
        with self.assertRaisesRegex(measure.MeasureError, "--by"):
            measure.loss_from(report, f["ref"], measure_receipts(self.home), self.key)
        first, then = measure.loss_from(report, f["ref"], measure_receipts(self.home), self.key, by="Dana")
        self.assertEqual((first["state"], then["state"], then["confirmed_by"], then["due_max"], then["loss"]), ("open", "confirmed", {"type": "person", "name": "Dana"}, 0, 3000))
        self.assertEqual(guarantee.loss_problems(then, self.key.public), [])
        f["receipt"] = None
        with self.assertRaisesRegex(measure.MeasureError, "no receipt"):
            measure.loss_from(report, f["ref"], measure_receipts(self.home), self.key)

    def test_policy_starter_sign_and_config(self):
        p = str(self.home / "new.json")
        self.assertEqual(self.run_cli("guarantee", "policy", "--new", p)[0], 0)
        self.assertEqual(self.run_cli("guarantee", "policy", "--new", p)[0], 2)  # never written over
        before = self.run_cli("guarantee", "policy", p)[1].split()[-1]
        self.assertEqual(self.run_cli("guarantee", "policy", p, "--sign")[0], 0)
        self.assertEqual(self.run_cli("guarantee", "policy", p)[1], f"OK, signed: {before}\n")
        a = self.run_cli("guarantee", "config", "--model", "m-1", "--prompt", p)[1]
        self.assertRegex(a, "^sha256:[0-9a-f]{64}\n$")
        self.assertNotEqual(a, self.run_cli("guarantee", "config", "--model", "m-2", "--prompt", p)[1])

    def test_a_promise_needs_a_person(self):
        code, _, err = self.run_cli("guarantee", "new", "--issuer", "X", "--config", "sha256:" + "a" * 64, "--policy", str(self.policy), "--currency", "usd",
                                    "--per-event", "100.00", "--exposure", "1000", "--stop-loss", "500")
        self.assertEqual(code, 1)
        self.assertIn("needs a person", err)


class TestReplay(Case):
    def test_cases_and_the_agents_command(self):
        early = refund("r-early", 1000, request="q-other", created="2026-12-05T00:00:00Z")
        found = measure.cases([{"order": order(), "refunds": [early, refund("r1")], "requests": [request()]}, {"order": None, "refunds": [], "requests": []}])
        self.assertEqual([(c["request"]["id"], [b["id"] for b in c["before"]], c["proposed"]) for c in found], [("gid://shopify/Return/5", ["r-early"], None)])
        agent = self.home / "agent.py"
        agent.write_text("import json,sys\nc=json.load(sys.stdin)\nprint('thinking')\nprint(json.dumps({'proposed': c['order']['paid']//2}))\n", "utf-8")
        with self.assertRaisesRegex(measure.MeasureError, "proposed"):
            measure.replay(found, POLICY, "sha256:" + "a" * 64, 0.01, home=self.home)
        measure.propose(found, f'"{Path(sys.executable).as_posix()}" "{agent.as_posix()}"')
        self.assertEqual(found[0]["proposed"], 3000)
        agent.write_text("print('no idea')\n", "utf-8")
        found[0]["proposed"] = None
        with self.assertRaisesRegex(measure.MeasureError, "something else"):
            measure.propose(found, f'"{Path(sys.executable).as_posix()}" "{agent.as_posix()}"')


class TestCertificates(Case):
    def test_a_certificate_is_kept_before_the_payment_and_a_no_is_not(self):
        terms, cert = signed_pair(self.key, amount=5000)
        with mock.patch("verfy.team.http_transport", lambda *_a: (200, {"certificate": cert, "terms": terms})):
            from verfy.money import Money
            got = guarantee.Coverage(config=terms["config_sha256"], home=self.home).ask(agent_kid=self.key.kid, amount=Money(5000, "usd"))
        self.assertEqual(got, cert)
        self.assertEqual(measure.find_certificate(self.home, cert["id"]), {"certificate": cert, "terms": terms})
        self.assertIsNone(measure.find_certificate(self.home, "cov_" + "0" * 16))

    def test_no_place_to_keep_it_no_payment(self):
        from verfy.money import Money
        from verfy.payments import NotCovered
        terms, cert = signed_pair(self.key, amount=5000)
        calls = []
        with mock.patch("verfy.team.http_transport", lambda _m, url, *_a: calls.append(url) or (200, {"certificate": cert, "terms": terms})), \
                mock.patch.object(measure, "keep_certificate", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(NotCovered, "disk full"):
                guarantee.Coverage(config=terms["config_sha256"], home=self.home).ask(agent_kid=self.key.kid, amount=Money(5000, "usd"))
        self.assertTrue(calls[-1].endswith(f"/coverage/{cert['id']}/released"))

    def test_a_shop_checks_one(self):
        terms, cert = signed_pair(self.key, amount=5000)

        def check(post, **over):
            return guarantee.check_coverage(cert, terms, **{"amount": 5000, "currency": "usd", "agent_kid": self.key.kid, "timeout": 5.0, "post": post, **over})

        yes = lambda *_a: (200, {"id": cert["id"], "covered": True})  # noqa: E731
        self.assertEqual(check(yes), {"covered": True, "why": None})
        self.assertEqual(check(yes, amount=5001)["covered"], False)
        self.assertEqual(check(yes, agent_kid="atl_" + "0" * 16)["covered"], False)
        self.assertEqual(check(yes, url="http://verfy.dev")["why"], "the address is not https")
        self.assertEqual(check(lambda *_a: (200, {"id": cert["id"], "covered": False, "why": "used"})), {"covered": False, "why": "used"})
        for bad in (lambda *_a: (200, {"id": "cov_x", "covered": True}), lambda *_a: (500, {"id": cert["id"], "covered": True}), lambda *_a: (200, "yes"), lambda *_a: 1 / 0):
            self.assertFalse(check(bad)["covered"])
        import threading
        import time
        t = time.monotonic()
        self.assertEqual(check(lambda *_a: threading.Event().wait(3) and None or (200, {"id": cert["id"], "covered": True}), timeout=0.3), {"covered": False, "why": "no answer in time"})
        self.assertLess(time.monotonic() - t, 2.0)
        self.assertFalse(guarantee.check_coverage("?", None, amount=1, currency="usd")["covered"])


def signed_pair(agent, amount):
    from verfy.canonical import digest
    company, cloud = Key.generate(), Key.generate()
    terms = guarantee.guarantee(company, issuer="Example", agent_public=agent.public, coverage_public=cloud.public, config="sha256:" + "c" * 64, policy_sha256=guarantee.policy_digest(POLICY),
                                currency="usd", per_event_max=10_000, exposure_max=100_000, stop_loss=50_000, days=30)
    now = datetime.now(timezone.utc)
    cert = guarantee.sign({"v": guarantee.COVERAGE, "id": "cov_" + "1" * 16, "agent_kid": agent.kid, "action": "refund", "amount": amount, "currency": "usd", "covered": True, "why": None,
                           "terms": terms["id"], "terms_sha256": digest(terms), "at": guarantee.iso(now), "until": guarantee.iso(now + timedelta(minutes=15))}, cloud)
    return terms, cert


if __name__ == "__main__":
    unittest.main()
