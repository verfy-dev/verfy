"""Commands added in 0.84.0: what an agent's payments got wrong, and a promise about it.

    verfy reconcile   the refunds in Shopify or Stripe next to the orders, your refund policy and the receipts
    verfy history     the error history of a report: worked out again, or exported for someone who does not trust you
    verfy loss        signed records of single mistakes
    verfy replay      a changed agent, tried on requests the shop kept, paying nothing
    verfy guarantee   the promise: its terms, and claims under it
    verfy cover       certificates: ask for one, check one
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any


def _cli():
    from . import cli
    return cli


def _fail(what: str, e: object, code: int = 2) -> int:
    print(f"verfy {what}: {e}", file=sys.stderr)
    return code


def _read(path: str, what: str) -> Any:
    return _cli()._read_json_arg(path, what)


def _write(path: str | Path, data: dict) -> Path:
    from .fileio import atomic_write
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(p, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return p


def _money(minor: float, currency: str) -> str:
    from .money import Money
    return f"{Money(int(round(minor)), currency)}"


def _percent(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.2f} %" if x < 0.1 else f"{x * 100:.1f} %"


def _part(text: str) -> float:
    """``1%`` or ``0.01``."""
    m = re.fullmatch(r"\s*(\d{1,3}(?:\.\d{1,6})?)\s*(%?)\s*", text)
    x = float(m.group(1)) / (100 if m.group(2) else 1) if m else 0.0
    if not 0 < x < 1:
        raise ValueError(f"{text!r} is not a part such as 1% or 0.01")
    return x


def _receipts(args) -> list[dict]:
    from .receipts import read_ledger
    return read_ledger(_cli()._ledger_path(args))


# ---------------------------------------------------------------- verfy reconcile

def _source(args) -> tuple[Any, Any]:
    """The payment system's client, and its bundles since ``--since``."""
    from .providers import Shopify, Stripe, since
    start = since(args.since)
    if args.source == "shopify":
        if not args.shop:
            raise ValueError("name the shop: --shop my-shop (the part before .myshopify.com)")
        client: Any = Shopify(args.shop, token_env=args.key_env or "SHOPIFY_TOKEN")
        return client, client.facts(start)
    if not args.orders:
        raise ValueError("Stripe does not know what was bought: give your shop's orders with --orders FILE (docs/spec/refund-policy.md shows the form)")
    orders = _read(args.orders, "reconcile")
    if not isinstance(orders, dict) or not all(isinstance(o, dict) for o in orders.values()):
        raise ValueError("--orders is a JSON object: {order id: {charge, currency, paid, shipping, created, delivered, lines, requests}}")
    client = Stripe(key_env=args.key_env or "STRIPE_KEY")
    return client, client.facts(start, orders)


def _print_history(cur: str, h: dict) -> None:
    c = _cli().c
    print(f"{h['payments']} payments, {_money(h['paid'], cur)} in all, {_money(h['average'], cur)} on average")
    for kind, k in sorted(h["kinds"].items(), key=lambda kv: -kv[1]["loss"]):
        print(f"  {c(kind.replace('_', ' '), '31'):<28} {k['count']:>5}   {_money(k['loss'], cur)} lost")
    if h["under_refunds"]:
        print(f"  {'too little was paid':<19} {h['under_refunds']:>5}   {_money(h['owed_to_customers'], cur)} still owed")
    if h["without_receipt"]:
        print(f"  {'no receipt':<19} {h['without_receipt']:>5}   paid without Verfy seeing it; not in the figures below")
    if h["to_check"]:
        print(f"  {'a person has to look':<19} {h['to_check']:>4}   something is not known; {_money(h['to_check_loss'], cur)} if all of them were wrong")
    if h.get("unjudged"):
        print("  not judged          " + ", ".join(f"{n} {why.replace('_', ' ')}" for why, n in sorted(h["unjudged"].items())))
    print(f"Wrong: {h['errors']} of {h['payments']} ({_percent(h['error_rate'])}). With 95 % confidence the true rate is below {c(_percent(h['error_rate_upper95']), '1')}.")
    print(f"Lost: {_money(h['lost'], cur)} ({_percent(h['loss_ratio'])} of the money paid); the largest {_money(h['largest'], cur)}")
    floor = h["fee_floor"]
    print(f"A promise to pay up to {_money(h['per_event_max'], cur)} for each mistake costs at least {c(_percent(floor), '1')} of the money paid"
          + (": measure more payments first." if floor >= 0.2 else "."))


def cmd_reconcile(args) -> int:
    from . import measure
    from .guarantee import iso, now_utc, policy_digest
    from .payments import ProviderRefused, ProviderUnknown
    from .providers import since
    cli = _cli()
    home, key = cli.verfy_home(), cli.get_key(None)
    actions = args.source in measure.ACTIONS
    try:
        if actions:
            if not args.file:
                raise ValueError(f"give the payments: verfy reconcile {args.source} FILE (docs/spec/reconcile-actions.md)")
            payments = _read(args.file, "reconcile")
            if not isinstance(payments, list) or not payments:
                raise ValueError("the file is a JSON list of payments: [{id, paid, facts}, ...]")
            from .canonical import digest
            result = measure.reconcile_actions(args.source, payments, home=home)
            policy, sha, api, start = None, digest({"v": "verfy.reconcile-actions/1", "action": args.source}), None, None
        else:
            if not args.policy:
                raise ValueError("give your refund policy: --policy refund-policy.json (write one with `verfy guarantee policy --new refund-policy.json`)")
            policy = _read(args.policy, "reconcile")
            start = since(args.since)
            client, bundles = _source(args)
            tick = (lambda n: print(f"\r{n} refunds read", end="", file=sys.stderr)) if sys.stderr.isatty() and not args.json else None
            result = measure.reconcile(bundles, [] if args.audit else _receipts(args), policy, key, home=home, source=args.source, start=start, audit=args.audit, progress=tick)
            if tick:
                print("\r" + " " * 30 + "\r", end="", file=sys.stderr)
            sha, api = policy_digest(policy), client.api
        if args.only:
            wanted = {ln.strip() for ln in Path(args.only).read_text("utf-8").splitlines() if ln.strip()}
            result = {k: [x for x in v if x["ref"] in wanted or x.get("receipt") in wanted] for k, v in result.items()}
        if not result["findings"] and not result["unjudged"]:
            print("No payment was found in that time." if not args.json else "{}")
            return 0
        hist = measure.histories(result, home=home, source=args.source, policy_sha256=sha, audit=args.audit or actions, config=args.config,
                                 per_event_max=args.per_event_max) if result["findings"] else {}
        rid = max(hist.values(), key=lambda h: h["payments"])["id"] if hist else "rec_" + "0" * 16
        report = {"id": rid, "made": iso(now_utc()), "source": args.source, "api": api, "audit": args.audit or actions, "engine": "verfy.reconcile/1",
                  "policy": policy, "policy_sha256": sha, "history": hist, **result, **({"since": iso(start)} if start else {}),
                  **({"config_sha256": args.config} if args.config else {})}
        path = measure.save_report(home, report, key)
    except (ValueError, measure.MeasureError, ProviderRefused, ProviderUnknown) as e:
        return _fail("reconcile", e, 2)
    wrong = sum(h["errors"] for h in hist.values())
    if args.json:
        print(json.dumps({k: v for k, v in report.items() if k != "policy"}, ensure_ascii=False, indent=2))
        return 1 if wrong else 0
    for cur, h in hist.items():
        _print_history(cur, h)
    for f in [x for x in result["findings"] if x["loss"] > 0 and x["kind"] != "no_receipt"][:args.show]:
        print(f"  {f['ref']}  {f['kind'].replace('_', ' ')}: paid {_money(f['paid'], f['currency'])}, at most {_money(f['due_max'], f['currency'])} was due")
    print(f"Report: {path}")
    if wrong and not (args.audit or actions):
        print("Next: `verfy loss confirm REFUND` writes a signed record of a mistake; `verfy history --export FOLDER` is for someone who wants to check.")
    return 1 if wrong else 0


# ---------------------------------------------------------------- verfy history

def cmd_history(args) -> int:
    from . import measure
    from .guarantee import signed_by
    cli = _cli()
    home = cli.verfy_home()
    try:
        if args.list:
            rows = []
            for p in sorted((measure.folder(home) / "reports").glob("*.json"), key=lambda p: p.stat().st_mtime):
                r = measure.load_report(home, str(p))[1]
                rows.append({"id": r["id"], "made": r["made"], "source": r["source"], "payments": sum(h["payments"] for h in r["history"].values()),
                             "errors": sum(h["errors"] for h in r["history"].values())})
            print(json.dumps(rows, indent=2) if args.json else "\n".join(f"{r['id']}  {r['made']}  {r['source']:<17} {r['errors']} wrong of {r['payments']}" for r in rows) or "No report yet.")
            return 0
        path, report = measure.load_report(home, args.report)
        if not signed_by(report, cli.get_key(None).public):
            print(f"{path}: not signed with this computer's key, or changed since", file=sys.stderr)
            return 1
        bad = measure.check_report(report)
        if args.export:
            files = measure.export_report(report, Path(args.export))
            print(f"Written to {args.export}: " + ", ".join(p.name for p in files))
            print(f"Anyone can work it out again, without Verfy:  python {Path(args.export) / 'recompute.py'} {args.export}")
        elif args.json:
            print(json.dumps({"id": report["id"], "history": report["history"], "recomputed": not bad, "differences": bad}, indent=2))
        else:
            print(f"{report['source']}, made {report['made']}" + (f", payments since {report['since']}" if report.get("since") else ""))
            for cur, h in report["history"].items():
                _print_history(cur, h)
            print("Every figure comes out the same when it is worked out again on this computer." if not bad else "These figures do NOT come out the same:\n  " + "\n  ".join(bad))
        return 1 if bad else 0
    except (ValueError, measure.MeasureError) as e:
        return _fail("history", e)


# ---------------------------------------------------------------- verfy loss

def cmd_loss(args) -> int:
    from . import guarantee, measure
    cli = _cli()
    home = cli.verfy_home()
    try:
        if args.action == "list":
            rows = list(measure.losses(home).values())
            print(json.dumps(rows, indent=2) if args.json else
                  "\n".join(f"{r['id']}  {r['state']:<10} {r['kind'].replace('_', ' '):<16} {_money(r['loss'], r['currency'])}  {r['receipt']}" for r in rows) or "No loss on record.")
            return 0
        if not args.what:
            raise ValueError(f"verfy loss {args.action} " + ("FILE" if args.action == "check" else "REFUND or RECEIPT" if args.action == "confirm" else "LOSS-ID"))
        if args.action == "check":
            doc = _read(args.what, "loss check")
            bad = guarantee.loss_problems(doc, cli.public_from(args.pub) if args.pub else None)
            print("OK: the record's figures agree" + (" and its signature is right" if args.pub else "; give --pub KEY to check the signature") if not bad else "\n".join(bad))
            return 1 if bad else 0
        key = cli.get_key(None)
        if args.action == "confirm":
            _, report = measure.load_report(home, args.report)
            have = {r["receipt"]: r for r in measure.losses(home).values()}
            made = measure.loss_from(report, args.what, _receipts(args), key, by=args.by or "")
            if made[-1]["receipt"] in have:
                raise ValueError(f"there is a record about this payment already: {have[made[-1]['receipt']]['id']}")
        else:
            now = measure.losses(home).get(args.what)
            if now is None:
                raise ValueError(f"there is no loss {args.what}")
            if not args.by:
                raise ValueError("say who decided it: --by YOUR-NAME")
            back = None
            if args.action == "recovered":
                from .money import Money
                if not args.amount:
                    raise ValueError("say how much came back: --amount 30.00")
                back = Money.major(args.amount, now["currency"]).minor
            made = [guarantee.loss_next(now, "recovered" if args.action == "recovered" else "rejected", key, by=args.by, recovered=back)]
        for r in made:
            measure.add_loss(home, r)
        r = made[-1]
        if args.out:
            _write(args.out, r)
        print(json.dumps(r, indent=2) if args.json else f"{r['id']}: {r['state']}, {r['kind'].replace('_', ' ')}, {_money(r['loss'], r['currency'])}")
        return 0
    except (ValueError, measure.MeasureError) as e:
        return _fail(f"loss {args.action}", e)


# ---------------------------------------------------------------- verfy replay

def cmd_replay(args) -> int:
    from . import measure
    from .guarantee import iso, now_utc
    from .payments import ProviderRefused, ProviderUnknown
    cli = _cli()
    home = cli.verfy_home()
    try:
        if args.action == "cases":
            if args.source not in ("shopify", "stripe"):
                raise ValueError("verfy replay cases shopify --shop my-shop --out cases.json (or stripe --orders FILE)")
            _, bundles = _source(args)
            found = measure.cases(bundles, args.limit)
            if not found:
                raise ValueError("no customer request was found in that time")
            _write(args.out or "cases.json", {"v": "verfy.replay-cases/1", "cases": found})
            print(f"{len(found)} requests written to {args.out or 'cases.json'}. Next: verfy replay run {args.out or 'cases.json'} --agent COMMAND --policy FILE --config HASH --fee 1%")
            return 0
        if not (args.source and args.policy and args.config and args.fee):
            raise ValueError("verfy replay run cases.json --policy FILE --config HASH --fee 1% [--agent COMMAND]")
        doc = _read(args.source, "replay")
        if not isinstance(doc, dict) or doc.get("v") != "verfy.replay-cases/1":
            raise ValueError("the file is what `verfy replay cases` wrote")
        policy = _read(args.policy, "replay")
        if args.agent:
            measure.propose(doc["cases"], args.agent, progress=(lambda n: print(f"\r{n} of {len(doc['cases'])}", end="", file=sys.stderr)) if sys.stderr.isatty() else None)
            _write(args.source, doc)
        got = measure.replay(doc["cases"], policy, args.config, _part(args.fee), home=home)
        measure.save_report(home, {"id": got["id"], "made": iso(now_utc()), "source": "replay", "audit": True, "engine": got["engine"], "policy": policy,
                                   "policy_sha256": got["policy_sha256"], "config_sha256": args.config, "history": {}, "findings": got["findings"], "unjudged": [],
                                   "replay": {k: got[k] for k in ("cases", "errors", "error_rate_upper95", "average", "fee", "passed", "temporary")}}, cli.get_key(None))
    except (ValueError, KeyError, measure.MeasureError, ProviderRefused, ProviderUnknown) as e:
        return _fail(f"replay {args.action}", e)
    if args.json:
        print(json.dumps(got, indent=2))
        return 0 if got["passed"] else 1
    cur = doc["cases"][0]["order"]["currency"]
    print(f"{got['cases']} requests, {got['errors']} answered wrongly. With 95 % confidence the true rate is below {_percent(got['error_rate_upper95'])}; a fee of {_percent(got['fee'])} was given.")
    for f in [x for x in got["findings"] if x["loss"] > 0 or x["owed"] > 0][:10]:
        print(f"  {f['ref']}: proposed {_money(f['paid'], cur)}, due {_money(f['due_min'], cur)} to {_money(f['due_max'], cur)}")
    if got["passed"]:
        t = got["temporary"]
        print(f"PASSED. A temporary guarantee may rest on {got['id']}: at most {_money(t['per_event_max'], cur)} for each mistake, until {t['payments_until_full']} real payments were measured.")
        print(f"  verfy guarantee new ... --config {args.config} --temporary {got['id']}")
        return 0
    print("DID NOT PASS: the new agent may not be covered yet.")
    return 1


# ---------------------------------------------------------------- verfy guarantee

STARTER = {"v": "verfy.refund-policy/1", "window_days": 30, "needs_return": True, "shipping": "fault_only", "restocking_bps": 0, "goodwill_max": 0}


def _team():
    from .team import _client
    return _client(_cli().verfy_home())


def _policy(args) -> int:
    from .guarantee import policy_digest, policy_problems, sign_policy
    path = args.new or args.what
    if args.new:
        if Path(args.new).exists():
            raise ValueError(f"{args.new} exists already")
        _write(args.new, STARTER)
        print(f"Written: {args.new}. Change it to what your shop promises its customers (docs/spec/refund-policy.md), then: verfy guarantee policy {args.new} --sign")
        return 0
    if not path:
        raise ValueError("verfy guarantee policy FILE [--sign], or --new FILE for a starter")
    doc = _read(path, "guarantee policy")
    if args.sign:
        doc = sign_policy(doc, _cli().get_key(None))
        _write(path, doc)
    bad = policy_problems(doc)
    if bad:
        print("\n".join(bad))
        return 1
    print(f"OK{', signed' if doc.get('sig') else ''}: {policy_digest(doc)}")
    return 0


def _config(args) -> int:
    from .guarantee import config_sha256
    if not args.model:
        raise ValueError("verfy guarantee config --model NAME [--prompt FILE] [--lock verfy.lock] [--rules policy.json ...]")
    prompt = Path(args.prompt).read_bytes() if args.prompt else b""
    print(config_sha256(model=args.model, prompt=prompt, lock=_read(args.lock, "guarantee config") if args.lock else None, policies=[_read(p, "guarantee config") for p in args.rules]))
    return 0


def _new(args) -> int:
    from . import guarantee, measure
    from .cli029 import _person
    from .money import Money
    from .receipts import unb64u
    cli = _cli()
    for name in ("issuer", "config", "policy_file", "currency", "per_event", "exposure", "stop_loss"):
        if not getattr(args, name):
            raise ValueError(f"--{name.replace('_file', '').replace('_', '-')} is missing")
    policy = _read(args.policy_file, "guarantee new")
    bad = guarantee.policy_problems(policy)
    if bad:
        raise ValueError("the refund policy: " + "; ".join(bad))
    if not _person("verfy guarantee new"):
        return 1
    cur = args.currency.lower()
    limits = {n: Money.major(getattr(args, n), cur).minor for n in ("per_event", "exposure", "stop_loss")}
    keys = _team().call("GET", "/.well-known/verfy-keys.json")
    cover = next((k for k in keys.get("keys", []) if k.get("use") == guarantee.COVERAGE and k.get("status") == "current"), None)
    if cover is None:
        raise ValueError("this Verfy Cloud publishes no key for certificates")
    key = cli.get_key(None)
    doc = guarantee.guarantee(key, issuer=args.issuer, agent_public=cli.public_from(args.agent) if args.agent else key.public, coverage_public=unb64u(cover["public"]),
                              config=args.config, policy_sha256=guarantee.policy_digest(policy), currency=cur, per_event_max=limits["per_event"], exposure_max=limits["exposure"],
                              stop_loss=limits["stop_loss"], days=args.days, covers=args.covers.split(",") if args.covers else guarantee.COVERS,
                              claim_window_days=args.claim_days, temporary=args.temporary)
    print(f"{args.issuer} promises to pay, from its own account, for mistakes of agent {doc['agent_kid']}:")
    print(f"  {', '.join(k.replace('_', ' ') for k in doc['covers'])}")
    print(f"  at most {_money(doc['per_event_max'], cur)} for one, {_money(doc['exposure_max'], cur)} open at one time; no new promises once {_money(doc['stop_loss'], cur)} was decided in a month")
    print(f"  until {doc['until']}; a claim within {doc['claim_window_days']} days of the payment")
    try:
        _, report = measure.load_report(cli.verfy_home(), None)
        h = report["history"].get(cur)
        if h:
            print(f"  measured in {report['id']}: {h['errors']} wrong of {h['payments']}, below {_percent(h['error_rate_upper95'])}; at this limit it costs you at least "
                  f"{_percent(min(1.0, h['error_rate_upper95'] * doc['per_event_max'] / h['average']) if h['average'] else 1.0)} of the money paid")
    except (measure.MeasureError, KeyError):
        print("  nothing was measured here yet: you do not know what this will cost. Start with `verfy reconcile`.")
    print("This is a promise your company can be held to. Have a lawyer read your contract with the customer first.")
    if input("Type yes to sign it: ").strip().lower() != "yes":
        print("Not signed.")
        return 1
    out = _write(args.out or f"{doc['id']}.json", doc)
    print(f"Signed: {out}. It is not in force until you send it: verfy guarantee send {out}")
    return 0


def _claim(args) -> int:
    """A claim from the three files, decided here first by the same open rules Verfy Cloud uses."""
    from . import guarantee, measure
    cli = _cli()
    home = cli.verfy_home()
    if args.what and re.fullmatch(r"loss_[0-9a-f]{16}", args.what):
        loss = measure.losses(home).get(args.what)
        if loss is None:
            raise ValueError(f"there is no loss {args.what}")
    elif args.what:
        loss = _read(args.what, "guarantee claim")
    else:
        raise ValueError("verfy guarantee claim LOSS-ID (see `verfy loss list`)")
    receipt = next((r for r in _receipts(args) if r.get("id") == loss.get("receipt")), None)
    if receipt is None:
        raise ValueError(f"the receipt {loss.get('receipt')} is not in this ledger")
    cover = ((receipt.get("action") or {}).get("args") or {}).get("cover")
    kept = measure.find_certificate(home, cover) if cover else None
    if kept is None:
        raise ValueError("this payment was made without a certificate, so no guarantee covers it" if not cover else f"the certificate {cover} is not on this computer")
    said = guarantee.decide(loss, kept["terms"], kept["certificate"], receipt)
    print(f"Decided here: {said['verdict']} {_money(said['payable'], said['currency']) if said['payable'] else ''} ({said['rule']}: {said['why']})")
    if args.dry_run:
        return 0 if said["verdict"] == "pay" else 1
    got = _team().call("POST", "/api/v1/claims", {"loss": loss, "certificate": kept["certificate"], "receipt": receipt})
    m, d = got["claim"], got["decision"]
    if (d["verdict"], d["payable"], d["rule"]) != (said["verdict"], said["payable"], said["rule"]):
        print(f"Verfy Cloud decided otherwise: {d['rule']}: {d['why']}. The rules are the same, so the files or a clock differ.", file=sys.stderr)
    print(json.dumps(got, indent=2) if args.json else f"{m['id']}: {m['state']}" + (f", {_money(m['payable'], m['currency'])} to pay until {m['due_at']}. When it is paid: verfy guarantee paid {m['id']} --provider NAME --ref PAYMENT" if m["state"] == "decided" else ""))
    return 0 if m["state"] == "decided" else 1


def cmd_guarantee(args) -> int:
    from . import guarantee
    from .cli029 import _person
    from .money import Money
    act = args.action
    try:
        if act == "policy":
            return _policy(args)
        if act == "config":
            return _config(args)
        if act == "new":
            return _new(args)
        if act == "claim":
            return _claim(args)
        if act == "check":
            if not args.what:
                raise ValueError("verfy guarantee check FILE [--pub COMPANY-KEY]")
            doc = _read(args.what, "guarantee check")
            bad = guarantee.guarantee_problems(doc, _cli().public_from(args.pub) if args.pub else None)
            print("\n".join(bad) if bad else f"OK: {doc['issuer']} signed it (key {doc['kid']})" + ("" if args.pub else ". Whether that key is really the company's, ask the company: --pub KEY"))
            return 1 if bad else 0
        if act in ("list", "claims"):
            got = _team().call("GET", "/api/v1/guarantee/terms" if act == "list" else "/api/v1/claims")
            rows = got["guarantees" if act == "list" else "claims"]
            if args.json:
                print(json.dumps(rows, indent=2))
            elif act == "list":
                for g in rows:
                    print(f"{g['id']}  {g['issuer']}  {'STOPPED: ' + g['stopped'].replace('_', ' ') if g['stopped'] else 'live'}  promised now {_money(g['exposure'], g['currency'])} of "
                          f"{_money(g['exposure_max'], g['currency'])}  {g['payments']} payments, {g['claims']} claims" + (f", {g['unpaid']} unpaid" if g["unpaid"] else ""))
            else:
                for m in rows:
                    print(f"{m['id']}  {m['state']:<8} {_money(m['payable'], m['currency'])}  {m['rule']}: {m['why']}" + (f"  pay until {m['due_at']}" if m["state"] == "decided" else ""))
            if not rows and not args.json:
                print("None yet.")
            return 0
        if not args.what:
            raise ValueError(f"verfy guarantee {act} " + {"send": "FILE", "withdraw": "gar_..."}.get(act, "clm_..."))
        if act == "send":
            doc = _read(args.what, "guarantee send")
            bad = guarantee.guarantee_problems(doc)
            if bad:
                raise ValueError("; ".join(bad))
            if not _person("verfy guarantee send"):
                return 1
            got = _team().call("POST", "/api/v1/guarantee/terms", {"guarantee": doc})
            print(f"In force: {got['id']}. Certificates: rec.pay(..., cover=Coverage(config={doc['config_sha256']!r})), or `verfy cover ask`.")
            return 0
        if act == "withdraw":
            if not re.fullmatch(r"gar_[0-9a-f]{16}", args.what):
                raise ValueError("name the guarantee: gar_...")
            if not _person("verfy guarantee withdraw"):
                return 1
            _team().call("POST", f"/api/v1/guarantee/terms/{args.what}/withdraw", {})
            print(f"{args.what} gives no new certificates from now on. The ones given before stand.")
            return 0
        if not re.fullmatch(r"clm_[0-9a-f]{16}", args.what):
            raise ValueError("name the claim: clm_...")
        if act == "paid":
            if not args.ref or not args.provider:
                raise ValueError("say which payment it was: --provider bank --ref PAYMENT-ID [--outcome RECEIPT-ID]")
            mine = next((m for m in _team().call("GET", "/api/v1/claims")["claims"] if m["id"] == args.what), None)
            if mine is None:
                raise ValueError(f"there is no claim {args.what}")
            amount = Money.major(args.amount, mine["currency"]).minor if args.amount else mine["payable"]
            payment: dict[str, Any] = {"provider": args.provider, "ref": args.ref, "checked": False}
            if args.outcome:  # what `verfy outcome` found at the payment system, in this ledger and signed
                from .receipts import verify_receipt
                r = next((x for x in _receipts(args) if x.get("id") == args.outcome), None)
                if r is None or not verify_receipt(r, _cli().get_key(None).public) or (r.get("outcome") or {}).get("status") != "ok":
                    raise ValueError(f"{args.outcome} is not a receipt of a check that succeeded")
                payment.update({"checked": True, "outcome_receipt": args.outcome})
            got = _team().call("POST", f"/api/v1/claims/{args.what}/paid", {"amount": amount, "payment": payment})["claim"]
        elif act == "close":
            got = _team().call("POST", f"/api/v1/claims/{args.what}/close", {})["claim"]
        else:  # source: a link for the shop's owner
            if not args.provider:
                raise ValueError("--provider stripe, or --provider shopify --shop my-shop.myshopify.com")
            shop = args.shop if not args.shop or "." in args.shop else f"{args.shop}.myshopify.com"
            link = _team().call("POST", f"/api/v1/claims/{args.what}/source", {"provider": args.provider, **({"shop": shop} if shop else {})})
            print("Send this link to the shop's owner. It lets Verfy Cloud read this one refund and nothing else, until "
                  f"{link['expires_at']}; the permission is given back at once:\n{link['url']}")
            return 0
        print(json.dumps(got, indent=2) if args.json else f"{got['id']}: {got['state']}")
        return 0
    except (ValueError, KeyError) as e:
        return _fail(f"guarantee {act}", e)


# ---------------------------------------------------------------- verfy cover

def cmd_cover(args) -> int:
    from . import guarantee
    from .money import Money
    from .payments import NotCovered
    cli = _cli()
    try:
        amount = Money.major(args.amount, args.currency) if args.amount and args.currency else None
        if args.action == "ask":
            if amount is None or not args.config:
                raise ValueError("verfy cover ask --amount 49.99 --currency usd --config HASH [--request ID]")
            try:
                cert = guarantee.Coverage(config=args.config).ask(agent_kid=args.agent_kid or cli.get_key(None).kid, amount=amount, request_id=args.request)
            except NotCovered as e:
                return _fail("cover ask", e, 1)
            if args.out:
                _write(args.out, cert)
            print(json.dumps(cert, indent=2) if args.json or not args.out else f"{cert['id']}: {'covered' if cert['covered'] else 'NOT covered: ' + str(cert['why'])}")
            return 0 if cert["covered"] else 1
        if not args.file or amount is None:
            raise ValueError("verfy cover check CERTIFICATE.json --amount 49.99 --currency usd [--terms GUARANTEE.json]")
        cert = _read(args.file, "cover check")
        from . import measure
        kept = measure.find_certificate(cli.verfy_home(), str(cert.get("id"))) if isinstance(cert, dict) else None
        terms = _read(args.terms, "cover check") if args.terms else kept and kept["terms"]
        if not terms and not args.pub:
            raise ValueError("give the guarantee it was given under (--terms FILE), or the key it is signed with (--pub KEY)")
        said = guarantee.check_coverage(cert, terms, amount=amount.minor, currency=amount.currency, coverage_public=cli.public_from(args.pub) if args.pub else None,
                                        url=args.url, timeout=args.timeout_ms / 1000)
        print(json.dumps(said) if args.json else "COVERED" if said["covered"] else f"NOT COVERED: {said['why']}")
        return 0 if said["covered"] else 1
    except ValueError as e:
        return _fail(f"cover {args.action}", e)


# ---------------------------------------------------------------- the parser

def _minor(text: str) -> int:
    n = int(text)
    if n <= 0:
        raise ValueError
    return n


def _where(x) -> None:
    x.add_argument("--shop", help="Shopify: the shop, such as my-shop")
    x.add_argument("--orders", metavar="FILE", help="Stripe: your shop's orders, as JSON")
    x.add_argument("--key-env", dest="key_env", metavar="NAME", help="the environment variable that holds your key (SHOPIFY_TOKEN, STRIPE_KEY); a key that can only read is enough")
    x.add_argument("--since", default="60d", help="how far back: 60d, 12h or a date (default 60d)")


def register(sub) -> None:
    p = sub.add_parser("reconcile", help="which of your agent's refunds were wrong: the payment system next to the orders, your refund policy and the receipts")
    p.add_argument("source", choices=["shopify", "stripe", "supplier_invoice", "purchase", "payout"], help="where the payments are; the last three read a file")
    p.add_argument("file", nargs="?", help="supplier_invoice, purchase, payout: the payments and what they are compared with, as JSON")
    _where(p)
    p.add_argument("--policy", metavar="FILE", help="your refund policy (verfy.refund-policy/1)")
    p.add_argument("--audit", action="store_true", help="refunds from before Verfy was there: no receipt is asked for")
    p.add_argument("--only", metavar="FILE", help="count only the refunds listed here, one id on each line (the ones your agent made)")
    p.add_argument("--config", metavar="HASH", help="the agent's setup these payments were made with (`verfy guarantee config`)")
    p.add_argument("--per-event-max", dest="per_event_max", type=_minor, metavar="N", help="the limit for one mistake, in the smallest unit (default: twice the average payment)")
    p.add_argument("--show", type=int, default=20, help="how many mistakes to list (default 20)")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_reconcile)

    p = sub.add_parser("history", help="the error history of a reconciliation: work it out again, or export it for someone who wants to check")
    p.add_argument("report", nargs="?", help="a report's id or file (default: the newest)")
    p.add_argument("--list", action="store_true")
    p.add_argument("--export", metavar="FOLDER", help="write the payments (without real ids), the summary and a script that works it out again")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_history)

    p = sub.add_parser("loss", help="signed records of single mistakes: confirm, reject, recovered, list, check")
    p.add_argument("action", choices=["confirm", "reject", "recovered", "list", "check"])
    p.add_argument("what", nargs="?", help="confirm: the refund or receipt; reject, recovered: the loss; check: a file")
    p.add_argument("--report", help="confirm: the report's id or file (default: the newest)")
    p.add_argument("--by", metavar="NAME", help="the person who decided it")
    p.add_argument("--amount", help="recovered: how much came back, such as 30.00")
    p.add_argument("--pub", metavar="KEY", help="check: the agent's public key")
    p.add_argument("--out", metavar="FILE")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_loss)

    p = sub.add_parser("replay", help="try a changed agent on requests your shop kept, paying nothing")
    p.add_argument("action", choices=["cases", "run"])
    p.add_argument("source", nargs="?", help="cases: shopify or stripe; run: the file `verfy replay cases` wrote")
    _where(p)
    p.add_argument("--limit", type=int, default=2000, help="cases: the newest N requests (at most 2000)")
    p.add_argument("--agent", metavar="COMMAND", help='run: your new agent; it reads one case as JSON and answers {"proposed": 3000}. It must not pay')
    p.add_argument("--policy", metavar="FILE")
    p.add_argument("--config", metavar="HASH", help="the new setup (`verfy guarantee config`)")
    p.add_argument("--fee", help="what you keep back for the promise, as a part of the money paid: 1%% or 0.01")
    p.add_argument("--out", metavar="FILE")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_replay)

    p = sub.add_parser("guarantee", help="a signed promise to pay for your agent's mistakes, and claims under it (your company pays, not Verfy)")
    p.add_argument("action", choices=["policy", "config", "new", "check", "send", "list", "withdraw", "claim", "claims", "paid", "close", "source"])
    p.add_argument("what", nargs="?", help="a file, a guarantee (gar_), a loss (loss_) or a claim (clm_)")
    p.add_argument("--new", metavar="FILE", help="policy: write a starter")
    p.add_argument("--sign", action="store_true", help="policy: sign it with this computer's key")
    p.add_argument("--model", help="config: the model's name")
    p.add_argument("--prompt", metavar="FILE", help="config: the system prompt")
    p.add_argument("--lock", metavar="FILE", help="config: verfy.lock")
    p.add_argument("--rules", metavar="FILE", action="append", default=[], help="config: a policy the agent runs under (repeat)")
    p.add_argument("--issuer", help="new: your company's name")
    p.add_argument("--agent", metavar="KEY", help="new: the agent's public key (default: this computer's)")
    p.add_argument("--config", metavar="HASH", help="new: the agent's setup, from `verfy guarantee config`")
    p.add_argument("--policy", dest="policy_file", metavar="FILE", help="new: the refund policy")
    p.add_argument("--currency", help="new")
    p.add_argument("--per-event", dest="per_event", metavar="AMOUNT", help="new: the most one mistake pays, such as 100.00")
    p.add_argument("--exposure", metavar="AMOUNT", help="new: the most that may be promised at one time")
    p.add_argument("--stop-loss", dest="stop_loss", metavar="AMOUNT", help="new: once this much was decided in a month, no new certificates")
    p.add_argument("--days", type=int, default=90, help="new: how long it holds (default 90)")
    p.add_argument("--claim-days", dest="claim_days", type=int, default=30, help="new: how long after a payment a claim may come (default 30)")
    p.add_argument("--covers", help="new: the kinds of mistake, with commas between (default: all but amount_mismatch)")
    p.add_argument("--temporary", metavar="rpl_...", help="new: the replay a changed agent passed")
    p.add_argument("--pub", metavar="KEY", help="check: the company's public key, as you know it from elsewhere")
    p.add_argument("--provider", help="paid: where your payment was made; source: stripe or shopify")
    p.add_argument("--ref", help="paid: your payment's id there")
    p.add_argument("--amount", help="paid: default what was decided")
    p.add_argument("--outcome", metavar="RECEIPT", help="paid: the receipt of `verfy outcome`, which looked the payment up")
    p.add_argument("--shop", help="source: the shop, such as my-shop.myshopify.com")
    p.add_argument("--dry-run", dest="dry_run", action="store_true", help="claim: decide here and send nothing")
    p.add_argument("--out", metavar="FILE")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_guarantee)

    p = sub.add_parser("cover", help="a certificate that one payment is covered: ask for it before paying, or check one you were shown")
    p.add_argument("action", choices=["ask", "check"])
    p.add_argument("file", nargs="?", help="check: the certificate")
    p.add_argument("--amount", help="such as 49.99")
    p.add_argument("--currency")
    p.add_argument("--config", metavar="HASH", help="ask: the agent's setup")
    p.add_argument("--agent-kid", dest="agent_kid", metavar="atl_...", help="ask: the agent's key id (default: this computer's)")
    p.add_argument("--request", metavar="ID", help="ask: the same id always gets the same answer")
    p.add_argument("--terms", metavar="FILE", help="check: the guarantee")
    p.add_argument("--pub", metavar="KEY", help="check: the key certificates are signed with (/.well-known/verfy-keys.json)")
    p.add_argument("--url", default="https://verfy.dev")
    p.add_argument("--timeout-ms", dest="timeout_ms", type=int, default=300, help="check: no answer by then means not covered (default 300)")
    p.add_argument("--out", metavar="FILE")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_cover)
