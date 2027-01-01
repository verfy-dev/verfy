"""Commands added in 0.50.0: ``verfy passport`` (an agent's identity as a W3C Verifiable Credential) and ``verfy mandate``
(a task mandate: the owner's signed hand-over to one agent key, with a budget and limits); in 0.51.0 ``verfy exchange``
(the agents listed on Verfy Exchange, their passports checked here) and passports tied to a domain."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _cli():
    from . import cli
    return cli


def _write(path: Path, data: dict) -> None:
    from .fileio import atomic_write
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _read(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------- verfy passport

def cmd_passport(args) -> int:
    from . import lifecycle, passport
    from .cli029 import _person
    cli = _cli()
    home = cli.verfy_home()
    folder = home / "passports"
    try:
        if args.action == "issue":
            if not args.name:
                print("verfy passport issue NAME (an agent key made with `verfy agent create NAME`)", file=sys.stderr)
                return 2
            if not _person("verfy passport issue"):
                return 1
            pub, cert = passport.agent_public(home, args.name)
            owner = cli.get_key(None)
            entry = lifecycle.load(home)["agents"].get(args.name) or {}
            vc = passport.issue(owner, args.name, pub, owner_name=args.owner or entry.get("owner"), organization=args.org,
                                model=args.model, framework=args.framework, tools=args.tool, kinds=args.kind, days=args.days,
                                attestations=passport.facts(home, args.name), cert_serial=cert.get("serial"), domain=args.domain,
                                parent=args.parent, scopes=args.scope, runtime=passport.runtime_facts(args.code))
            out = Path(args.out) if args.out else folder / f"{args.name}.json"
            _write(out, vc)
            print(f"Passport for {args.name} ({vc['credentialSubject']['id']}), signed by {vc['issuer']}, valid until {vc['validUntil']}:")
            print(f"  {out}")
            print("Anyone can check it offline: verfy passport verify " + str(out))
            if args.domain:
                print(f"Publish `verfy passport issuers` at https://{args.domain}/.well-known/verfy-issuers.json so the domain vouches for your key.")
            return 0
        if args.action == "issuers":
            print(json.dumps(passport.issuers_document(cli.get_key(None)), indent=2))
            return 0
        if args.action == "record":
            return _record(args, home, folder)
        if args.action == "show" and args.record:
            return _show_record(args, folder)
        if args.action == "show":
            vc = _read(Path(args.name)) if args.name and Path(args.name).is_file() else _read(folder / f"{args.name}.json")
            if vc is None:
                print(f"verfy passport: no passport {args.name}", file=sys.stderr)
                return 2
            print(json.dumps(vc, indent=2, ensure_ascii=False))
            return 0
        if args.action == "verify":
            vc = passport.load_json(args.name)
            from . import workrecord
            if workrecord.is_record(vc):
                return _show_record(args, folder)
            revocations = passport.load_json(args.revocations) if args.revocations else _read(folder / "revocations.json")
            if args.online:  # 0.53.0: the issuer's own list, as published in Verfy Cloud
                from . import team as teamlib
                url = teamlib.team_url(home) or "https://verfy.dev"
                revocations = teamlib.passport_revocations(url, str(vc.get("issuer"))) or passport.revocation_list_empty(str(vc.get("issuer")))
            res = passport.check(vc, issuer=args.issuer, revocations=revocations)
            if args.check_domain:
                dom = passport.check_domain(vc)
                res["domain"] = dom
                if not dom["ok"]:
                    res["problems"].append(dom["problem"])
                    res["ok"] = False
            if args.ledger:
                from .receipts import read_ledger
                led = passport.check_ledger(vc, read_ledger(Path(args.ledger)))
                res["ledger"] = led
                res["problems"] += [f"ledger: {p}" for p in led["problems"]]
                res["ok"] = res["ok"] and led["ok"]
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(("VALID" if res["ok"] else "NOT VALID") + f"  {res['agent']}  {res['subject']}")
                print(f"  issuer {res['issuer']}, until {res.get('valid_until')}")
                if res.get("domain", {}).get("ok"):
                    print(f"  {res['domain']['domain']} lists the issuer (/.well-known/verfy-issuers.json)")
                for p in res["problems"]:
                    print(f"  - {p}")
            return 0 if res["ok"] else 1
        if args.action == "revoke":
            if not args.name:
                print("verfy passport revoke NAME (or the passport file)", file=sys.stderr)
                return 2
            if not _person("verfy passport revoke"):
                return 1
            path = Path(args.name) if Path(args.name).is_file() else folder / f"{args.name}.json"
            vc = passport.load_json(path)
            rl = passport.revocation_list(cli.get_key(None), [vc["id"]], previous=_read(folder / "revocations.json"))
            _write(folder / "revocations.json", rl)
            print(f"Revoked {vc['id']}.")
            _push(lambda t: t.publish_passport_revocations(home, rl), "published in Verfy Cloud: `verfy passport verify --online` and Verfy Exchange see it",
                  f"publish {folder / 'revocations.json'} where the passport is checked (--revocations)")
            return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"verfy passport: {e}", file=sys.stderr)
        return 2
    return 2


def _record(args, home: Path, folder: Path) -> int:
    """``verfy passport record NAME --deal deal.json``: the agent's months, as both sides signed them (0.84.0)."""
    from . import cli_work, passport, workrecord
    from .cli029 import _person
    if not args.name:
        print("verfy passport record NAME --deal deal.json (every deal the agent works under)", file=sys.stderr)
        return 2
    if not _person("verfy passport record"):
        return 1
    if args.withdraw:
        subject = _read(folder / f"{args.name}.json")
        did = ((subject or {}).get("credentialSubject") or {}).get("id")
        if not did:
            raise ValueError(f"no passport {args.name}")
        return _to_exchange(home, {"withdraw": did}, "Taken off Verfy Exchange. A later record still has to hold every deal and month that was shown.")
    doc = workrecord.build(_cli().get_key(None), [cli_work.finished(f) for f in args.deal or []])
    vc = _read(folder / f"{args.name}.json")
    if vc is not None and (vc.get("credentialSubject") or {}).get("id") != doc["credentialSubject"]["id"]:
        raise ValueError(f"these deals are not about {args.name}: its passport has another key")
    if args.publish:  # first: a record the Exchange refuses does not replace the good one here
        if not passport.check(vc or {})["ok"]:
            raise ValueError(f"only an agent with a valid passport has a public record: verfy passport issue {args.name}")
        code = _to_exchange(home, {"record": doc}, "Published: the agent's page on Verfy Exchange shows every month of it.")
        if code:
            return code
    out = Path(args.out) if args.out else folder / f"{args.name}.record.json"
    _write(out, doc)
    print(workrecord.table(workrecord.check(doc)))
    print(f"Work record of {doc['credentialSubject']['name']}, valid until {doc['validUntil'][:10]}:\n  {out}\nAnyone can check it offline: verfy passport verify {out}")
    return 0


def _to_exchange(home: Path, body: dict, done: str) -> int:
    from . import team as teamlib
    try:
        teamlib.publish_record(home, body)
    except teamlib.TeamError as e:
        print(f"Verfy Cloud did not take it: {e}", file=sys.stderr)
        return 3
    print(done)
    return 0


def _show_record(args, folder: Path) -> int:
    from . import workrecord
    doc = _read(Path(args.name)) if args.name and Path(args.name).is_file() else _read(folder / f"{args.name}.record.json")
    if doc is None:
        print(f"verfy passport: no work record {args.name}; the owner makes one with `verfy passport record`", file=sys.stderr)
        return 2
    res = workrecord.check(doc)
    if args.issuer and res["issuer"] != args.issuer:
        res["problems"].append(f"issued by {res['issuer']}, not by {args.issuer}")
        res["ok"] = False
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 1
    from .cli_truth import show
    print(("VALID" if res["ok"] else "NOT VALID") + f"  work record of {show(res['agent'], 100)}  {show(res['subject'], 100)}")
    print(f"  issuer {show(res['issuer'], 100)}, until {show(res['valid_until'], 40)}")
    for p in res["problems"]:
        print(f"  - {show(p, 300)}")
    if res["ok"]:  # the figures of a record that does not hold up are not repeated
        print(workrecord.table(res))
        print("\n".join(f"Note: {n}." for n in res["notes"]))
    return 0 if res["ok"] else 1


# ---------------------------------------------------------------- verfy exchange (0.51.0)

def _exchange_base(args) -> str:
    if args.url:
        return args.url
    from . import team as teamlib
    return teamlib.team_url(_cli().verfy_home()) or "https://verfy.dev"


def cmd_exchange(args) -> int:
    from . import exchange
    try:
        if args.action == "search":
            rows = exchange.search(_exchange_base(args), args.capability)
            if args.json:
                print(json.dumps(rows, indent=2, ensure_ascii=False))
                return 0
            if not rows:
                print("No agent is listed" + (f" for {args.capability}" if args.capability else "") + " on Verfy Exchange yet. List yours on the Exchange page in Verfy Cloud.")
            for l in rows:
                ok = "passport OK" if l["check"]["ok"] else "passport NOT VALID: " + "; ".join(l["check"]["problems"][:2])
                print(f"{l.get('slug'):30} {str(l.get('title'))[:40]:40} by {l.get('seller')}  {exchange.price(l.get('pricing'))}  [{ok}]")
                print(f"{'':30} {exchange.record_text(l.get('record'))}; {', '.join(l.get('capabilities') or [])}")
            return 0
        if args.action == "show":
            if not args.slug:
                print("verfy exchange show SLUG", file=sys.stderr)
                return 2
            l = exchange.show(args.slug, _exchange_base(args), check_domain=args.check_domain)
            if args.json:
                print(json.dumps(l, indent=2, ensure_ascii=False))
                return 0 if l["check"]["ok"] else 1
            print(f"{l.get('title')}  ({l.get('agent')}, by {l.get('seller')})")
            print(f"  {l.get('summary')}")
            print(f"  {exchange.price(l.get('pricing'))}; {exchange.record_text(l.get('record'))}")
            if l.get("seller_domains"):
                print(f"  the seller proved it controls {', '.join(l['seller_domains'])} (DNS, checked by Verfy Cloud)")
            print(("  passport VALID" if l["check"]["ok"] else "  passport NOT VALID") + f" (checked here): agent {l['check']['subject']}, owner {l['check']['issuer']}")
            for p in l["check"]["problems"]:
                print(f"    - {p}")
            if "domain_check" in l:
                d = l["domain_check"]
                print(f"  domain: {d['domain']} lists the owner's key" if d["ok"] else f"  domain: {d['problem']}")
            if args.out:
                Path(args.out).write_text(json.dumps(l.get("passport"), indent=2, ensure_ascii=False) + "\n", "utf-8")
                print(f"  passport written to {args.out}")
            if l.get("work_record"):  # 0.84.0: checked here too, as the passport is
                from . import workrecord
                w = l["work_check"]
                print(("  work record VALID" if w["ok"] else "  work record NOT VALID") + " (checked here)")
                for p in w["problems"]:
                    print(f"    - {p}")
                if w["ok"]:
                    print("\n".join("  " + x for x in [*workrecord.table(w).splitlines(), *(f"Note: {n}." for n in w["notes"])]))
            return 0 if l["check"]["ok"] and l.get("domain_check", {"ok": True})["ok"] else 1
    except (OSError, ValueError) as e:
        print(f"verfy exchange: {e}", file=sys.stderr)
        return 2
    return 2


# ---------------------------------------------------------------- verfy mandate

def _push(call, done: str, otherwise: str) -> None:
    """Send something to Verfy Cloud when this machine is enrolled; say what happened either way."""
    from . import team as teamlib
    if teamlib.load_team(_cli().verfy_home()) is None:
        print(f"  Not enrolled in Verfy Cloud: {otherwise}.")
        return
    try:
        call(teamlib)
        print(f"  {done[:1].upper() + done[1:]}.")
    except (OSError, ValueError, teamlib.TeamError) as e:
        print(f"  Verfy Cloud did not take it ({e}); {otherwise}.", file=sys.stderr)


def _hours(text: str) -> int:
    from .cli029 import _minutes
    return _minutes(text)


def cmd_mandate(args) -> int:
    from . import identity, passport
    from .cli029 import _person
    cli = _cli()
    home = cli.verfy_home()
    folder = home / "mandates"
    if args.action == "check":  # an AP2 mandate or x402 requirements (0.33.0)
        if not args.agent or args.amount is None:
            print("verfy mandate check FILE --amount N [--currency C] [--payee P] [--key JWK]", file=sys.stderr)
            return 2
        from .cli029 import cmd_mandate as check_payment
        args.file = args.agent
        return check_payment(args)
    try:
        if args.action == "issue":
            if not args.agent or not args.task:
                print("verfy mandate issue AGENT --task \"...\" [--budget N --currency USD] [--ask-over N] [--deny-kind KIND] [--tool PATTERN] [--for 8h]", file=sys.stderr)
                return 2
            if not _person("verfy mandate issue"):
                return 1
            pub, _ = passport.agent_public(home, args.agent)
            m = identity.mandate(cli.get_key(None), to_public=pub, to_agent=args.agent, task=args.task, budget=args.budget,
                                 currency=args.currency or "", ask_over=args.ask_over, deny_kinds=args.deny_kind, tools=args.tool,
                                 minutes=_hours(args.duration), merchants=args.merchant, scopes=args.scope)
            out = Path(args.out) if args.out else folder / f"{m['id']}.json"
            _write(out, m)
            from .control import _record
            _record(home, "mandate_issue", {"id": m["id"], "agent": args.agent, "to_kid": m["to_kid"], "task": m["mandate"]["task"],
                                            "until": m["expires_at"], **{k: m["mandate"][k] for k in ("budget", "currency", "ask_over", "deny_kinds", "merchants") if k in m["mandate"]}})
            print(f"Mandate {m['id']} for {args.agent} ({m['to_kid']}) until {m['expires_at']}:")
            print(f"  task: {m['mandate']['task']}")
            for r in m["rules"]:
                print(f"  rule: {r['message']}")
            if m["mandate"].get("merchants"):
                print(f"  merchants: {', '.join(m['mandate']['merchants'])}")
            print(f"  {out}")
            print("The agent works under it with Recorder(key=..., delegation=json.load(open(FILE))).")
            return 0
        if args.action == "payments":  # 0.54.0: the ledger in Verfy Cloud, to reconcile with the payment provider
            from . import team as teamlib
            if not args.agent:
                print("verfy mandate payments MANDATE_ID [--json]", file=sys.stderr)
                return 2
            data = teamlib.mandate_payments(home, args.agent)
            if getattr(args, "json", False):
                print(json.dumps(data, indent=2))
                return 0
            cur = data.get("currency") or ""
            print(f"{args.agent}: spent {data.get('spent')} of {data.get('budget')} {cur}".rstrip())
            for p in data.get("payments") or []:
                state = "paid   " if p.get("allowed") else "refused"
                print(f"  {p.get('at', '')[:19]}  {state}  {p.get('amount')} {p.get('currency') or ''}  {p.get('merchant') or '-'}  {p.get('key')}"
                      + (f"  ({p.get('reason')})" if p.get("reason") else ""))
            return 0
        if args.action == "list":
            gone = identity.revoked_ids(_read(folder / "revoked.json"))
            for f in sorted(folder.glob("mnd_*.json")):
                m = _read(f) or {}
                state = "revoked" if m.get("id") in gone else ("ended" if (identity._time(m.get("expires_at")) or identity._now()) < identity._now() else "in force")
                print(f"{m.get('id')}  {m.get('to_agent')}  until {m.get('expires_at')}  {state}  {(m.get('mandate') or {}).get('task', '')[:60]}")
            return 0
        if args.action == "verify":
            files = [*([args.agent] if args.agent else []), *(args.files or [])]
            if not files:
                print("verfy mandate verify FILE [FILE...] (the mandate, then each hand-over under it, in order)", file=sys.stderr)
                return 2
            chain = [passport.load_json(f) for f in files]
            owner = None
            if args.owner:
                from .receipts import public_from
                owner = identity.public_from_did(args.owner) if args.owner.startswith("did:key:") else public_from(args.owner)
            owner_kid = (chain[0].get("mandate") or {}).get("owner") or chain[0].get("from_kid")
            doc = passport.load_json(args.revoked) if args.revoked else _read(folder / "revoked.json")
            revoked = identity.revoked_ids(doc, owner_kid=owner_kid)
            res = identity.verify_chain(chain, owner_public=owner, revoked=revoked)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(("VALID" if res["ok"] else "NOT VALID") + f"  {res['links']} link(s); task: {(chain[0].get('mandate') or {}).get('task', '-')}")
                for p in res["problems"]:
                    print(f"  - {p}")
            return 0 if res["ok"] else 1
        if args.action == "revoke":
            if not args.agent:
                print("verfy mandate revoke ID", file=sys.stderr)
                return 2
            if not _person("verfy mandate revoke"):
                return 1
            doc = identity.revoke_mandates(cli.get_key(None), [args.agent], previous=_read(folder / "revoked.json"), reason=args.reason or "")
            _write(folder / "revoked.json", doc)
            from .control import _record
            _record(home, "mandate_revoke", {"id": args.agent})
            print(f"Revoked {args.agent}. Agents on this computer stop working under it at their next action.")
            _push(lambda t: t.revoke_mandates(home, doc), "sent to Verfy Cloud: agents on your organization's other machines (Recorder(budget=\"cloud\")) stop at their next action",
                  f"elsewhere, give {folder / 'revoked.json'} to `verfy mandate verify --revoked`")
            return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"verfy mandate: {e}", file=sys.stderr)
        return 2
    return 2


def cmd_start(args) -> int:
    """``verfy start`` (0.52.0): set up and see it work, in about a minute."""
    from . import start
    return start.run(_cli().verfy_home(), yes=args.yes)


def cmd_shell_watch(args) -> int:
    """``verfy shell-watch on|off|status`` (0.52.0): every shell command Claude Code runs, under ``verfy run --watch``."""
    from . import shellwatch
    from .cli029 import _person
    home = _cli().verfy_home()
    try:
        if args.action == "on":
            st = shellwatch.turn_on(home)
            print(f"On. Claude Code runs every shell command through {st['script']} (CLAUDE_CODE_SHELL_PREFIX in ~/.claude/settings.json).")
            print("Every program those commands start is checked" + (" before it runs (Linux)." if sys.platform.startswith("linux") else
                                                                       ", seen within 50 ms and stopped when the policy refuses it."))
            print("Restart Claude Code for it to take effect.")
            return 0
        if args.action == "off":
            if not _person("verfy shell-watch off"):
                return 1
            shellwatch.turn_off(home)
            print("Off. Restart Claude Code for it to take effect.")
            return 0
        st = shellwatch.status(home)
        print(("on: " if st["on"] else "off") + (f"{st['prefix']}" if st["on"] else (f" (CLAUDE_CODE_SHELL_PREFIX is {st['prefix']})" if st["prefix"] else "")))
        return 0
    except (OSError, ValueError) as e:
        print(f"verfy shell-watch: {e}", file=sys.stderr)
        return 2


def register(sub) -> None:
    p = sub.add_parser("start", help="set up and see it work, in about a minute: this computer, your agents, and four actions checked side by side")
    p.add_argument("--yes", action="store_true", help="answer yes to each question (protect the agents found, watch Claude Code's commands)")
    p.set_defaults(fn=cmd_start)
    p = sub.add_parser("shell-watch", help="Claude Code: run every shell command it spawns under `verfy run --watch`, so programs started later are seen (on, off, status)")
    p.add_argument("action", choices=["on", "off", "status"])
    p.set_defaults(fn=cmd_shell_watch)

    p = sub.add_parser("passport", help="an agent's identity as a W3C Verifiable Credential: issue, show, verify (offline), revoke; and its work record")
    p.add_argument("action", choices=["issue", "show", "verify", "revoke", "issuers", "record"])
    p.add_argument("name", nargs="?", help="the agent (issue, show, revoke) or the passport file (verify)")
    p.add_argument("--record", action="store_true", help="show: the agent's work record, from the months both sides signed (0.84.0)")
    p.add_argument("--deal", action="append", metavar="FILE", help="record: a deal of `verfy timesheet`, with its signed months next to it (repeat for every deal)")
    p.add_argument("--publish", action="store_true", help="record: show it on the agent's page on Verfy Exchange")
    p.add_argument("--withdraw", action="store_true", help="record: take it off Verfy Exchange")
    p.add_argument("--domain", help="issue: the domain your organization controls; publish `verfy passport issuers` at https://DOMAIN/.well-known/verfy-issuers.json")
    p.add_argument("--check-domain", dest="check_domain", action="store_true", help="verify: also check that the domain the passport names lists its issuer")
    p.add_argument("--model", help="issue: the model the agent runs")
    p.add_argument("--framework", help="issue: the framework it is built with")
    p.add_argument("--tool", action="append", help="issue: a tool or pattern it may use (repeat)")
    p.add_argument("--kind", action="append", help="issue: a kind of action it may take (repeat)")
    p.add_argument("--owner", help="issue: who answers for it (default: its owner in `verfy agent register`)")
    p.add_argument("--org", help="issue: the organization")
    p.add_argument("--parent", help="issue: the did:key of the agent that starts this one")
    p.add_argument("--code", help="issue: the agent's code file; its SHA-256 goes into the passport's runtime facts")
    p.add_argument("--scope", action="append", help="issue: CAPABILITY:RESOURCE it may act on, listed in the passport (repeat)")
    p.add_argument("--days", type=int, default=90, help="issue: how long it is valid (default 90, at most 365)")
    p.add_argument("--out", help="issue: where to write it (default ~/.verfy/passports/NAME.json)")
    p.add_argument("--issuer", help="verify: the did:key the passport must be issued by")
    p.add_argument("--revocations", help="verify: the issuer's revocation list (default: this computer's)")
    p.add_argument("--ledger", help="verify: also check that every receipt in this ledger was signed by the passport's key")
    p.add_argument("--online", action="store_true", help="verify: check the issuer's revocation list as published in Verfy Cloud")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_passport)

    p = sub.add_parser("exchange", help="the agents listed on Verfy Exchange, their passports checked here: search, show")
    p.add_argument("action", choices=["search", "show"])
    p.add_argument("slug", nargs="?", help="show: the listing's address (verfy.dev/exchange/SLUG)")
    p.add_argument("--capability", help="search: only agents that list this capability")
    p.add_argument("--check-domain", dest="check_domain", action="store_true", help="show: also check the owner's domain")
    p.add_argument("--out", help="show: write the passport to this file")
    p.add_argument("--url", help="the Verfy Cloud address (default: your team's, else https://verfy.dev)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_exchange)

    p = sub.add_parser("mandate", help="task mandates: your signed hand-over to one agent key, with a budget and limits (issue, list, verify, revoke); check a payment against an AP2 mandate or x402 requirements (check)")
    p.add_argument("action", choices=["issue", "list", "verify", "revoke", "check", "payments"])
    p.add_argument("agent", nargs="?", help="issue: the agent (a key made with `verfy agent create`); revoke: the mandate id; check: the AP2 mandate or x402 file")
    p.add_argument("files", nargs="*", help="verify: the mandate, then each hand-over under it, in order")
    p.add_argument("--task", help="issue: what the agent is to do")
    p.add_argument("--budget", type=float, help="issue: the most it may pay in all, under this mandate")
    p.add_argument("--currency", help="issue: the currency of the budget (a payment in another one is refused)")
    p.add_argument("--merchant", action="append", help="issue: a merchant it may pay (repeat; default: any)")
    p.add_argument("--scope", action="append", help="issue: CAPABILITY:RESOURCE it may act on, such as fs.read:/srv/app/** or http:https://api.example.com/** (repeat; default: any)")
    p.add_argument("--ask-over", dest="ask_over", type=float, help="issue: a payment above this asks a person")
    p.add_argument("--deny-kind", dest="deny_kind", action="append", help="issue: a kind of action it may not take (repeat)")
    p.add_argument("--tool", action="append", help="issue: an action or pattern it may take (repeat; default: any)")
    p.add_argument("--for", dest="duration", default="8h", help="issue: how long (default 8h, at most 7 days: 168h)")
    p.add_argument("--out", help="issue: where to write it (default ~/.verfy/mandates/ID.json)")
    p.add_argument("--owner", help="verify: the owner's public key or did:key the mandate must be signed with")
    p.add_argument("--revoked", help="verify: the owner's list of revoked mandates")
    p.add_argument("--reason", help="revoke: why")
    p.add_argument("--amount", help="check: the payment's amount")
    p.add_argument("--payee", help="check: who is paid")
    p.add_argument("--key", help="check: the signer's public JWK (JSON file): also check the merchant's or user's signature inside")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_mandate)
