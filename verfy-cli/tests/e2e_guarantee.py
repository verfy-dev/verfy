"""The whole way of a guarantee with the real CLI, against a real Verfy Cloud (0.84.0).

Not a unit test: Verfy Cloud's own tests start it with a server on this computer (src/server/guarantee.cli.test.ts).
Only the shop is made up; everything else is what a customer runs.

    VERFY_HOME=<empty folder> python e2e_guarantee.py URL ENROLLMENT-CODE
"""

import io
import json
import os
import re
import sys
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from verfy import cli, guarantee, measure
from verfy.money import Money
from verfy.payments import NotCovered, Refund
from verfy.recorder import Recorder

HOME = Path(os.environ["VERFY_HOME"])
URL, CODE = sys.argv[1:3]
POLICY = {"v": guarantee.POLICY, "window_days": 30, "needs_return": True, "shipping": "fault_only"}


class Shop:
    """A shop that keeps what it was told, as Shopify would."""
    name, api = "shopify", "2026-10"
    made: list = []

    def __init__(self, *_a, **_k):
        pass

    def prepare(self, facts, amount, options):
        return {}

    def refund(self, args, amount, *, key, prepared, options):
        rid = f"gid://shopify/Refund/{len(self.made) + 1}"
        self.made.append((rid, args, amount, key))
        return Refund(rid, "succeeded", amount, "sha256:" + "0" * 64, self.api)

    def find(self, args, key):
        return next((Refund(r, "succeeded", a, None, self.api) for r, _f, a, k in self.made if k == key), None)

    def facts(self, start):
        for rid, args, amount, key in self.made:
            oid, line = args["order"], "gid://shopify/LineItem/1"
            yield {"order": {"id": oid, "currency": "usd", "paid": 6000, "shipping": 0, "created": "2026-12-01T00:00:00Z", "delivered": "2026-12-02T00:00:00Z", "shipped": True,
                             "lines": {line: {"qty": 2, "total": 6000, "tax": 0}}},
                   "refunds": [{"id": rid, "order": oid, "charge": None, "amount": amount.minor, "currency": "usd", "status": "succeeded",
                                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "receipt": key, "request": "gid://shopify/Return/" + oid[-1],
                                "lines": [{"id": line, "qty": 1}], "body_sha256": "sha256:" + "0" * 64}],
                   "requests": [{"id": "gid://shopify/Return/" + oid[-1], "order": oid, "lines": [{"id": line, "qty": 1}], "reason": "fault", "asked": "2026-12-10T00:00:00Z", "received": True}]}


def run(*argv, want=0):
    out = io.StringIO()
    with redirect_stdout(out):
        code = cli.main(list(argv))
    print("$ verfy " + " ".join(argv) + "\n" + out.getvalue())
    if code != want:
        sys.exit(f"exit code {code}, not {want}")
    return out.getvalue()


def main():
    # only a person signs, sends and withdraws a promise; this test is that person
    for p in (mock.patch("verfy.cli029._person", lambda _w: True), mock.patch("builtins.input", lambda _q: "yes"), mock.patch("verfy.providers.Shopify", Shop)):
        p.start()
    policy, prompt = HOME / "refund-policy.json", HOME / "prompt.txt"
    policy.write_text(json.dumps(POLICY), "utf-8")
    prompt.write_text("You answer refund requests.", "utf-8")
    run("init")
    run("team", "enroll", "--url", URL, "--code", CODE)
    config = run("guarantee", "config", "--model", "model-1", "--prompt", str(prompt)).strip()
    run("guarantee", "new", "--issuer", "Example Agents Ltd", "--config", config, "--policy", str(policy), "--currency", "usd", "--per-event", "100.00", "--exposure", "1000.00",
        "--stop-loss", "500.00", "--out", str(HOME / "guarantee.json"))
    run("guarantee", "check", str(HOME / "guarantee.json"))
    run("guarantee", "send", str(HOME / "guarantee.json"))

    rec = Recorder(agent="refund-bot", home=HOME, on_error="raise", upload="auto", policy_rules=False)
    cover = guarantee.Coverage(config=config, home=HOME)
    wrong = rec.pay(Shop(), order="gid://shopify/Order/1", amount=Money(6000, "usd"), cover=cover)  # half of it was due
    rec.pay(Shop(), order="gid://shopify/Order/2", amount=Money(3000, "usd"), cover=cover)
    try:
        rec.pay(Shop(), order="gid://shopify/Order/3", amount=Money(10_001, "usd"), cover=cover)
        sys.exit("a payment above the limit was covered")
    except NotCovered as e:
        print(f"refused: {e}")
    if len(Shop.made) != 2:
        sys.exit("a payment without a certificate was sent")

    out = run("reconcile", "shopify", "--shop", "my-shop", "--policy", str(policy), "--config", config, want=1)
    if "Wrong: 1 of 2" not in out or "at most 30.00 USD was due" not in out:
        sys.exit("the mistake was not found")
    run("history")
    run("history", "--export", str(HOME / "export"))
    loss = re.search(r"loss_[0-9a-f]{16}", run("loss", "confirm", wrong.refund.id)).group()
    run("guarantee", "claim", loss, "--dry-run")
    out = run("guarantee", "claim", loss)
    if "Decided here: pay 30.00 USD (G0" not in out or "30.00 USD to pay until" not in out:
        sys.exit("the claim was not decided as the rules say")
    claim = re.search(r"clm_[0-9a-f]{16}", out).group()
    run("guarantee", "paid", claim, "--provider", "bank", "--ref", "TR-1")
    run("guarantee", "close", claim)
    if "closed" not in run("guarantee", "claims"):
        sys.exit("the claim is not closed")
    if "2 payments, 1 claims" not in run("guarantee", "list"):
        sys.exit("the guarantee does not count its payments")

    # a certificate that was used is not live any more, whoever shows it
    cert = measure.find_certificate(HOME, wrong.intent["action"]["args"]["cover"])
    (HOME / "cert.json").write_text(json.dumps(cert["certificate"]), "utf-8")
    if "NOT COVERED: used" not in run("cover", "check", str(HOME / "cert.json"), "--amount", "60.00", "--currency", "usd", "--url", URL, "--timeout-ms", "20000", want=1):
        sys.exit("a used certificate still covers")
    run("cover", "ask", "--amount", "20.00", "--currency", "usd", "--config", config, "--request", "e2e-request-1", "--out", str(HOME / "live.json"))
    run("cover", "check", str(HOME / "live.json"), "--amount", "20.00", "--currency", "usd", "--url", URL, "--timeout-ms", "20000")

    # another model is another agent: not covered, until a replay it passed
    config2 = run("guarantee", "config", "--model", "model-2", "--prompt", str(prompt)).strip()
    if "agent_changed" not in run("cover", "ask", "--amount", "20.00", "--currency", "usd", "--config", config2, want=1):
        sys.exit("a changed agent was covered")
    run("replay", "cases", "shopify", "--shop", "my-shop", "--out", str(HOME / "cases.json"))
    agent = HOME / "agent.py"
    agent.write_text("import json, sys\nprint(json.dumps({'proposed': json.load(sys.stdin)['order']['paid'] // 2}))\n", "utf-8")
    doc = json.loads((HOME / "cases.json").read_text("utf-8"))
    run("replay", "run", str(HOME / "cases.json"), "--agent", f'"{Path(sys.executable).as_posix()}" "{agent.as_posix()}"', "--policy", str(policy), "--config", config2, "--fee", "1%", want=1)  # two cases show nothing
    doc["cases"] = [json.loads(json.dumps(doc["cases"][0]).replace("Order/1", f"Order/{i}").replace("Order/2", f"Order/{i}").replace("Return/1", f"Return/{i}").replace("Return/2", f"Return/{i}")) | {"proposed": 3000}
                    for i in range(100, 400)]
    (HOME / "cases.json").write_text(json.dumps(doc), "utf-8")
    rpl = re.search(r"rpl_[0-9a-f]{16}", run("replay", "run", str(HOME / "cases.json"), "--policy", str(policy), "--config", config2, "--fee", "0.01")).group()
    run("guarantee", "new", "--issuer", "Example Agents Ltd", "--config", config2, "--policy", str(policy), "--currency", "usd", "--per-event", "30.00", "--exposure", "300.00",
        "--stop-loss", "100.00", "--temporary", rpl, "--out", str(HOME / "g2.json"))
    run("guarantee", "send", str(HOME / "g2.json"))
    run("cover", "ask", "--amount", "30.00", "--currency", "usd", "--config", config2, "--out", str(HOME / "c2.json"))
    run("guarantee", "withdraw", json.loads((HOME / "g2.json").read_text("utf-8"))["id"])
    run("cover", "ask", "--amount", "30.00", "--currency", "usd", "--config", config2, want=1)

    invoices = [{"id": f"INV-{i}", "paid": 5000, "facts": {"order": {"currency": "usd", "lines": {"sku-1": {"qty": 10, "unit": 500}}}, "received": {"sku-1": 10 - i}, "invoiced_before": {},
                                                           "invoice": {"currency": "usd", "lines": {"sku-1": {"qty": 10, "unit": 500}}, "tax": 0, "shipping": 0}, "extras_max": 0}} for i in range(2)]
    (HOME / "invoices.json").write_text(json.dumps(invoices), "utf-8")
    if "INV-1  not received: paid 50.00 USD, at most 45.00 USD was due" not in run("reconcile", "supplier_invoice", str(HOME / "invoices.json"), want=1):
        sys.exit("the invoice was not compared")
    print("E2E OK")


if __name__ == "__main__":
    main()
