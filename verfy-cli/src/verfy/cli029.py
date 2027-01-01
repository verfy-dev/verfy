"""Commands added in 0.29.0: stop and resume, emergency access, the daily summary, plain-language rules, rule packs,
observe mode, the policy simulator, time stamps, disclosure, evidence packs, exports, disputes, agent keys and
mandate checks. ``register`` adds them to the parser in cli.py."""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path


def _cli():
    from . import cli
    return cli


def _person(what: str) -> bool:
    """Only a person at a terminal opens or loosens these; an agent's hook is refused earlier (VFY-SELF-003)."""
    if sys.stdin.isatty() and sys.stdout.isatty():
        return True
    print(f"verfy: {what} needs a person at a terminal (run it yourself, not through an agent or a script).", file=sys.stderr)
    return False


def _seconds(text: str) -> int:
    """``900``, ``15m``, ``2h`` or ``1d`` as seconds."""
    t = str(text).strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(t[-1:], None)
    try:
        return int(t[:-1]) * mult if mult else int(t)
    except ValueError:
        raise SystemExit(f"verfy: {text!r} is not a time such as 900, 15m or 2h") from None


def _user_policy_file() -> Path:
    return _cli().home_file("policy.json")


def _read_user_policy() -> dict:
    p = _user_policy_file()
    if p.exists() and p.read_text("utf-8").strip():
        data = json.loads(p.read_text("utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{p} is not a JSON object")
        return data
    return {}


def _write_user_policy(data: dict) -> Path:
    from .fileio import atomic_write
    from .policy import load_policy
    load_policy(data)  # never write a policy that would not load
    p = _user_policy_file()
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(p, json.dumps(data, indent=2) + "\n")
    team = _cli().home_file("team") / "policy.json"
    if team.exists():
        print(f"Note: your team's policy ({team}) is in force on this device, so this file applies when you leave the team.")
    return p


def _confirm(prompt: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        print("verfy: add --yes to write it without a question.", file=sys.stderr)
        return False
    return input(prompt + " [y/N] ").strip().lower() in ("y", "yes")


# ---------------------------------------------------------------- stop / resume / break glass

def cmd_stop(args) -> int:
    from . import control
    control.stop(_cli().verfy_home(), args.agent, args.reason or "")
    who = f"the agent `{args.agent}`" if args.agent else "every agent on this computer"
    print(f"Stopped {who}. Every action is blocked (VFY-STOP-001) until a person runs `verfy resume{' --agent ' + args.agent if args.agent else ''}`.")
    return 0


def cmd_resume(args) -> int:
    from . import control
    if not _person("verfy resume"):
        return 1
    left = control.resume(_cli().verfy_home(), args.agent)
    print("Running again." if not left else f"Resumed {args.agent}; still stopped: {', '.join((left.get('agents') or {}).keys()) or 'every agent'}.")
    return 0


def cmd_breakglass(args) -> int:
    from . import control
    home = _cli().verfy_home()
    if args.action == "status":
        st = control.state(home)
        bg = st["breakglass"]
        print(f"Emergency access open until {bg['until']} ({bg['id']}: {bg['reason']}; rules {', '.join(bg['rules'])})." if bg else "No emergency access is open.")
        if st["stop"]:
            print("Stopped: " + ("every agent" if st["stop"].get("all") else ", ".join((st["stop"].get("agents") or {}).keys())))
        return 0
    if args.action == "end":
        bg = control.close_breakglass(home)
        print(f"Closed emergency access {bg['id']}." if bg else "No emergency access was open.")
        return 0
    if not _person("verfy breakglass"):
        return 1
    if not args.reason:
        print("verfy breakglass: say why with --reason; it is recorded.", file=sys.stderr)
        return 2
    rules = args.rule or ["*"]
    print(f"Emergency access for {args.minutes} minute(s): " + ("every rule that asks is waived." if rules == ["*"] else "these rules are waived: " + ", ".join(rules) + "."))
    print("What guards Verfy, a stop and protected paths stay on. Every action in this time is recorded with this window's id.")
    if input("Type yes to open it: ").strip().lower() != "yes":
        print("Nothing opened.")
        return 1
    bg = control.open_breakglass(home, args.minutes, args.reason, rules)
    print(f"Open until {bg['until']} ({bg['id']}). `verfy breakglass end` closes it sooner.")
    return 0


def _minutes(text: str) -> int:
    """``10m``, ``2h`` or a number of minutes."""
    t = str(text).strip().lower()
    if t.endswith("h") and t[:-1].isdigit():
        return int(t[:-1]) * 60
    if t.endswith("m") and t[:-1].isdigit():
        return int(t[:-1])
    if t.isdigit():
        return int(t)
    raise ValueError(f"--for: {text} is not a time such as 10m or 2h")


def cmd_grant(args) -> int:
    """``verfy grant`` (0.48.0): just-in-time permission for one agent, for a while, within what it names."""
    from . import control
    home = _cli().verfy_home()
    if args.agent in (None, "list"):
        grants = control.active(home)
        if not grants:
            print("No grant is in force.")
        for g in grants:
            scope = "; ".join(f"{k} {', '.join(g[k])}" for k in ("tools", "commands", "rules") if g.get(k))
            print(f"{g['id']}  {g['agent']}{'  key ' + g['key'] if g.get('key') else ''}  until {g['until']}  {scope}  ({g['reason']})")
        return 0
    if args.agent == "revoke":
        gone = control.revoke_grant(home, args.id)
        print("Ended: " + ", ".join(g["id"] for g in gone) if gone else "No such grant is in force.")
        return 0
    if not _person("verfy grant"):
        return 1
    try:
        minutes = _minutes(args.duration)
        key = control.key_of(home, args.agent) if args.key else None
        bound = f" (only calls signed with its key {key})" if key else ""
        print(f"{args.agent}{bound} may, for {minutes} minute(s), do what the rules would ask a person about, within:")
        for k, v in (("tools", args.tool), ("commands", args.command), ("rules", args.rule)):
            if v:
                print(f"  {k}: {', '.join(v)}")
        print("What a rule denies, what guards Verfy and a stop stay on. Each action it lets through is recorded with the grant's id.")
        if not args.yes and input("Type yes to give it: ").strip().lower() != "yes":
            print("Nothing given.")
            return 1
        g = control.open_grant(home, args.agent, minutes, args.reason or "", args.tool, args.command, args.rule, key=key)
    except ValueError as e:
        print(f"verfy grant: {e}", file=sys.stderr)
        return 2
    print(f"Given until {g['until']} ({g['id']}). `verfy grant revoke {g['id']}` ends it sooner.")
    return 0


def cmd_today(args) -> int:
    from . import daily
    from .receipts import read_ledger, verify_ledger
    path = _cli()._ledger_path(args)
    receipts = read_ledger(path) if path.exists() else []
    day = date.fromisoformat(args.date) if args.date else None
    s = daily.summarize(receipts, day)
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    verified = None
    if receipts and _cli().home_file("key.json").exists() and not args.ledger:
        verified = bool(verify_ledger(receipts, _cli().get_key(None).public).get("ok"))
    print(daily.text(s, verified))
    return 0


# ---------------------------------------------------------------- plain-language rules, packs, observe, simulate

def cmd_rule(args) -> int:
    from . import plainrules
    args.text = " ".join(args.text or [])
    if args.action == "list":
        pol = _read_user_policy()
        rules = pol.get("rules", [])
        if not rules and not pol.get("packs"):
            print("No rules of your own yet. Add one: verfy rule add \"ask before payments over 50\"")
        for r in rules:
            print(f"  {r.get('id', '?'):44} {r.get('verdict', 'ask'):5} {r.get('message', r.get('pattern', ''))}")
        if pol.get("packs"):
            print("Packs: " + ", ".join(pol["packs"]))
        return 0
    if args.action == "remove":
        new, hit = plainrules.remove_rule(_read_user_policy(), args.text)
        if not hit:
            print(f"verfy: no rule with the id {args.text!r} (verfy rule list)", file=sys.stderr)
            return 1
        print(f"Removed {args.text} from {_write_user_policy(new)}.")
        return 0
    try:
        r = plainrules.compile_rule(args.text)
    except plainrules.PlainRuleError as e:
        print(str(e), file=sys.stderr)
        return 2
    print(f"Rule:   {r['text']}")
    print(f"Does:   {r['says']}")
    print("Adds to your policy:")
    print("  " + json.dumps(r["patch"], indent=2).replace("\n", "\n  "))
    if args.action == "explain":
        return 0
    if not _confirm("Write this to your policy?", args.yes):
        print("Nothing written.")
        return 1
    print(f"Written to {_write_user_policy(plainrules.apply_patch(_read_user_policy(), r['patch']))}.")
    return 0


def cmd_pack(args) -> int:
    from . import plainrules
    if args.action == "list":
        mine = set(_read_user_policy().get("packs") or [])
        for name, p in plainrules.PACKS.items():
            print(f"  {'*' if name in mine else ' '} {name:10} {p['about']}")
        print("  (* = in your policy)  verfy policy pack add NAME")
        return 0
    if not args.name:
        print("verfy: name a pack (verfy policy pack list)", file=sys.stderr)
        return 2
    if args.action == "show":
        print(json.dumps(plainrules.pack_patch(args.name), indent=2))
        return 0
    pol = _read_user_policy()
    new = plainrules.add_pack(pol, args.name) if args.action == "add" else plainrules.remove_pack(pol, args.name)
    print(f"{'Added' if args.action == 'add' else 'Removed'} the {args.name} pack: {_write_user_policy(new)}.")
    return 0


def cmd_mode(args) -> int:
    observe = args.policy_cmd == "observe"
    if observe and not _person("verfy policy observe"):
        return 1
    pol = _read_user_policy()
    days = getattr(args, "days", None) if observe else None
    pol.pop("observe_until", None)
    if observe:
        pol["mode"] = "observe"
        if days:
            # 0.77.0: observe for a first week, then enforce on its own (precheck.settle reads it)
            from datetime import datetime, timedelta, timezone
            pol["observe_until"] = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        pol.pop("mode", None)
    p = _write_user_policy(pol)
    if observe:
        print(f"Observe mode ({p}): nothing is blocked; each receipt records what would have happened (decision.would)."
              + (f" Until {pol['observe_until']}, then Verfy enforces again by itself." if days else ""))
        print("What guards Verfy, a stop and protected paths stay on. `verfy today` lists what would have been blocked; `verfy policy enforce` ends it.")
    else:
        print(f"Enforcing again ({p}).")
    return 0


def cmd_simulate(args) -> int:
    from . import simulate
    from .policy import load_policy
    cli = _cli()
    current = cli.get_policy(argparse_ns(policy=None))
    new = cli._guard_home(load_policy(args.file))
    if args.source == "claude":
        actions = list(simulate.claude_actions(days=args.days))
        where = f"Claude Code's transcripts from the last {args.days} day(s)"
    else:
        actions = simulate.file_actions(Path(args.source))
        where = args.source
    res = simulate.simulate(actions, current, new)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    b, a = res["before"], res["after"]
    print(f"{res['total']} actions from {where}")
    print(f"  now:      {b.get('allow', 0)} allowed, {b.get('ask', 0)} asked, {b.get('deny', 0)} blocked")
    print(f"  with it:  {a.get('allow', 0)} allowed, {a.get('ask', 0)} asked, {a.get('deny', 0)} blocked")
    if not res["changed"]:
        print("No action would get a different answer.")
    for ch in res["changed"][:args.limit]:
        print(f"  {ch['before']:5} -> {ch['after']:5}  {ch['tool']}  {ch['summary']}  ({', '.join(ch['rules'][:3])})")
    if len(res["changed"]) > args.limit:
        print(f"  ... and {len(res['changed']) - args.limit} more (--json for all)")
    return 0


def argparse_ns(**kw):
    import argparse
    return argparse.Namespace(**kw)


# ---------------------------------------------------------------- time stamps, disclosure, evidence, export, disputes

def cmd_timestamp(args) -> int:
    from . import tsa
    from .receipts import read_ledger, receipt_hash
    cli = _cli()
    if args.action == "verify":
        receipts = read_ledger(cli._ledger_path(args)) if cli._ledger_path(args).exists() else None
        out = tsa.check_file(Path(args.file), receipts, Path(args.ca) if args.ca else None)
        print(f"Stamped hash  {out['head']}")
        print(f"Time          {out['gen_time']}  (serial {out['serial']})")
        if receipts is not None:
            print(f"Ledger        {'receipt #' + str(out['seq']) + ' (and every receipt before it)' if out['seq'] is not None else 'NOT a receipt in this ledger'}")
        sig = {"ok": "checked with OpenSSL: OK", "bad": "checked with OpenSSL: FAILED", "not checked": "not checked here; run:"}[out["signature"]]
        print(f"Signature     {sig}" + (f"\n  {out['command']} -CAfile <the authority's CA certificates>" if out["signature"] == "not checked" else ""))
        return 0 if out["signature"] != "bad" and (receipts is None or out["seq"] is not None) else 1
    if args.action == "list":
        d = cli.verfy_home() / "timestamps"
        for f in sorted(d.glob("*.json")) if d.exists() else []:
            m = json.loads(f.read_text("utf-8"))
            print(f"  #{m.get('seq')}  {m.get('gen_time')}  {m.get('tsa')}  {f.with_suffix('.tsr').name}")
        return 0
    receipts = read_ledger(cli._ledger_path(args))
    if not receipts:
        print("verfy: the ledger is empty; nothing to stamp yet.", file=sys.stderr)
        return 1
    head = receipt_hash(receipts[-1])
    info = tsa.stamp(head, args.tsa)
    path = tsa.save(cli.verfy_home(), info, receipts[-1].get("seq"))
    print(f"Stamped receipt #{receipts[-1].get('seq')} ({head}) at {info['gen_time']} by {args.tsa}.")
    print(f"Saved {path}. Check it: verfy timestamp verify {path}")
    return 0


def cmd_disclose(args) -> int:
    from . import disclose
    from .receipts import public_from, read_ledger
    cli = _cli()
    if args.action == "verify":
        doc = json.loads(Path(args.file).read_text("utf-8"))
        res = disclose.verify_disclosure(doc, public_from(args.pub))
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  receipt #{res['receipt'].get('seq')} {res['receipt'].get('tool')} ({res['receipt'].get('verdict')}), {res['receipt'].get('issued_at')}")
        for k, v in res["shown"].items():
            print(f"  shown   {k} = {json.dumps(v)}")
        for k in res["hidden"]:
            print(f"  hidden  {k}")
        for p in res["problems"]:
            print(f"  problem {p}")
        return 0 if res["ok"] else 1
    receipts = read_ledger(cli._ledger_path(args))
    target = next((r for r in receipts if r.get("seq") == args.seq), None)
    if target is None:
        print(f"verfy: no receipt #{args.seq}", file=sys.stderr)
        return 1
    key = cli.get_key(None)
    doc = disclose.disclose(target, json.loads(Path(args.args).read_text("utf-8")), [s.strip() for s in args.show.split(",") if s.strip()], key.hash_salt())
    text = json.dumps(doc, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, "utf-8")
        print(f"Wrote {args.out}. The reader checks it with: verfy disclose verify {args.out} --pub {key.to_json(False)['public']}")
    else:
        print(text, end="")
    return 0


def cmd_evidence(args) -> int:
    from . import __version__, evidence
    from .receipts import read_ledger, verify_ledger
    cli = _cli()
    path = cli._ledger_path(args)
    receipts = read_ledger(path)
    key = cli.get_key(None)
    ver = verify_ledger(receipts, key.public)
    data = evidence.build(receipts, ver, kid=key.kid, public=key.to_json(False)["public"], policy=cli.get_policy(argparse_ns(policy=None)),
                          frameworks=evidence.names(args.framework), version=__version__, ledger_text=path.read_text("utf-8"),
                          since=args.since, until=args.until)
    out = Path(args.out or f"verfy-evidence-{date.today().isoformat()}.zip")
    out.write_bytes(data)
    print(f"Wrote {out} ({len(receipts)} receipts, chain {'intact' if ver.get('ok') else 'BROKEN'}): summary, controls, report.html, report.pdf, the ledger and how to check it.")
    return 0 if ver.get("ok") else 1


def cmd_export(args) -> int:
    from . import __version__, export
    from .receipts import public_from, read_ledger
    cli = _cli()
    if args.action == "verify":
        text = Path(args.file).read_text("utf-8")
        pub = public_from(args.pub)
        if args.format == "acta":
            items = json.loads(text) if text.lstrip().startswith("[") else [json.loads(x) for x in text.splitlines() if x.strip()]
            res = export.verify_acta(items, pub)
        elif args.format == "aar":
            res = export.verify_aar([x for x in text.splitlines() if x.strip()], pub.hex())
        else:
            print("verfy: OCSF events and OTLP logs are not signed; check the ledger they came from with verfy verify.", file=sys.stderr)
            return 2
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  {res['count']} receipts ({res['draft']})")
        for e in res["errors"][:20]:
            print("  " + e)
        return 0 if res["ok"] else 1
    receipts = read_ledger(cli._ledger_path(args))
    if args.format in ("splunk", "webhook", "datadog", "elastic", "sentinel"):
        return _export_siem(args, receipts, __version__)
    if args.format == "otel":
        body = export.otel(receipts, __version__)
        if args.to:
            import urllib.request
            req = urllib.request.Request(args.to, data=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - the collector the person named
                    print(f"Sent {len(receipts)} receipts as OTLP log records to {args.to} (HTTP {resp.status}).", file=sys.stderr)
            except OSError as e:
                print(f"verfy export: {args.to} did not take the logs ({e}).", file=sys.stderr)
                return 1
            return 0
        text = json.dumps(body, separators=(",", ":")) + "\n"
        if args.out:
            Path(args.out).write_text(text, "utf-8")
            print(f"Wrote {len(receipts)} receipts as OTLP log records to {args.out}.", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    if args.format == "ocsf":
        lines = [json.dumps(e, separators=(",", ":")) for e in export.ocsf(receipts, __version__)]
    elif args.format == "acta":
        lines = [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in export.acta(receipts, cli.get_key(None))]
    else:
        lines = export.aar(receipts, cli.get_key(None))
    text = "\n".join(lines) + ("\n" if lines else "")
    if args.out:
        Path(args.out).write_text(text, "utf-8")
        print(f"Wrote {len(lines)} {args.format} records to {args.out}.", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def _export_siem(args, receipts: list[dict], version: str) -> int:
    import os
    import platform

    from . import siem
    if not args.to:
        print(f"verfy export: {args.format} needs --to URL", file=sys.stderr)
        return 2
    var_name = args.key_from or {"splunk": "VERFY_SPLUNK_TOKEN", "datadog": "VERFY_DATADOG_API_KEY", "elastic": "VERFY_ELASTIC_API_KEY",
                                 "sentinel": "VERFY_SENTINEL_SECRET"}.get(args.format, "VERFY_WEBHOOK_SECRET")
    shared = os.environ.get(var_name, "")
    if not shared:
        print("verfy export: set the environment variable " + ("named with --key-from" if args.key_from else var_name) + " first; it is never read from the command line", file=sys.stderr)
        return 2
    state = _cli().home_file("export-state.json")
    dest = f"{args.format}:{args.to}"
    todo = receipts if args.all else siem.new_since(receipts, state, dest)
    host = platform.node() or "localhost"
    try:
        if args.format == "splunk":
            n = siem.send_splunk(args.to, shared, todo, version, host) if todo else 0
        elif args.format == "datadog":
            n = siem.send_datadog(args.to, shared, todo, version, host) if todo else 0
        elif args.format == "elastic":
            n = siem.send_elastic(args.to, shared, todo, version, host) if todo else 0
        elif args.format == "sentinel":
            tenant, client = os.environ.get("VERFY_SENTINEL_TENANT", ""), os.environ.get("VERFY_SENTINEL_CLIENT_ID", "")
            if not (tenant and client):
                print("verfy export: sentinel needs VERFY_SENTINEL_TENANT and VERFY_SENTINEL_CLIENT_ID too", file=sys.stderr)
                return 2
            n = siem.send_sentinel(args.to, siem.sentinel_token(tenant, client, shared), todo, version, host) if todo else 0
        else:
            n = siem.send_webhook(args.to, shared.encode("utf-8"), todo, version, host) if todo else 0
    except OSError as e:
        print(f"verfy export: {args.to} did not take them ({e}); nothing is marked as sent.", file=sys.stderr)
        return 1
    siem.remember(todo, state, dest)
    print(f"Sent {n} receipts to {args.to} ({args.format})" + ("" if args.all else "; a next run sends only newer ones") + ".", file=sys.stderr)
    return 0


def cmd_dispute(args) -> int:
    from . import dispute
    from .receipts import read_ledger
    cli = _cli()
    if args.action in ("verify", "send"):
        if not args.file:
            print(f"usage: verfy dispute {args.action} FILE", file=sys.stderr)
            return 2
        doc = json.loads(Path(args.file).read_text("utf-8"))
        res = dispute.verify_dispute(doc)
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  finding: {res.get('finding')}")
        for p in res["problems"]:
            print("  " + p)
        if args.action == "verify" or not res["ok"]:
            return 0 if res["ok"] else 1
        from . import team
        try:
            sent = team.send_dispute(cli.verfy_home(), doc)
        except team.TeamError as e:
            print(f"verfy: {e}", file=sys.stderr)
            return 1
        enrolled = "an enrolled device of your team" if sent.get("signer_enrolled") else "a key that is not an enrolled device of your team"
        print(f"Sent to Verfy Cloud ({sent.get('id')}); signed by {enrolled}.")
        print("An owner or admin names the person who decides under Disputes. Verfy does not judge.")
        return 0
    doc = dispute.open_dispute(read_ledger(cli._ledger_path(args)), args.seq, args.claim or "", cli.get_key(None), args.by or "")
    out = Path(args.out or f"{doc['id']}.json")
    out.write_text(json.dumps(doc, indent=2) + "\n", "utf-8")
    print(f"Finding: {dispute.FINDINGS[doc['finding']]}")
    for f in doc["facts"][1:]:
        print(f"  {f}")
    print(f"Wrote {out}. Anyone can check it: verfy dispute verify {out}")
    print("This finding comes from fixed rules; a person decides who is responsible.")
    return 0


# ---------------------------------------------------------------- agent keys, mandates

def _agent_lifecycle(args, home: Path) -> int:
    from . import lifecycle
    if not args.name:
        print(f"usage: verfy agent {args.action} NAME", file=sys.stderr)
        return 2
    if not _person(f"verfy agent {args.action}"):
        return 1
    try:
        if args.action == "register":
            if not args.owner:
                print("verfy agent register: --owner WHO (the person who answers for this agent)", file=sys.stderr)
                return 2
            entry = lifecycle.register(home, args.name, args.owner, args.days)
        elif args.action == "approve":
            entry = lifecycle.approve(home, args.name)
        elif args.action == "suspend":
            entry = lifecycle.suspend(home, args.name, args.reason or "")
        elif args.action == "resume":
            entry = lifecycle.resume(home, args.name)
        elif args.action == "transfer":
            if not args.owner:
                print("verfy agent transfer: --owner WHO (the new owner)", file=sys.stderr)
                return 2
            entry = lifecycle.transfer(home, args.name, args.owner)
        else:
            entry = lifecycle.retire(home, args.name, args.reason or "")
            folder = home / "agents" / args.name
            if (folder / "cert.json").exists() and not (folder / "revoked.json").exists():  # its key stops being one you stand behind
                from . import identity
                cert = json.loads((folder / "cert.json").read_text("utf-8"))
                identity.save_json(folder / "revoked.json", identity.revoke(_cli().get_key(None), cert, args.reason or "retired"))
    except ValueError as e:
        print(f"verfy agent {args.action}: {e}", file=sys.stderr)
        return 2
    what = {"registered": "registered; a person approves it with verfy agent approve", "approved": "approved: it may act",
            "suspended": "suspended: every action it tries is blocked until verfy agent resume", "retired": "retired: blocked for good"}
    print(f"{args.name}: {what.get(entry['state'], entry['state'])}" + (f" (owner {entry.get('owner')}" + (f", expires {entry['expires'][:10]}" if entry.get("expires") else "") + ")"))
    return 0


def _agent_list(args, home: Path, keys: Path) -> int:
    from . import lifecycle
    from .receipts import read_ledger
    receipts: list[dict] = []
    # this computer's ledger, and the ledger next to each agent key (verfy agent create), so those agents are not idle
    for ledger in [home / "ledger.jsonl", *(sorted(keys.glob("*/ledger.jsonl")) if keys.exists() else [])]:
        try:
            receipts += read_ledger(ledger) if ledger.exists() else []
        except ValueError:
            continue
    rows = lifecycle.overview(home, receipts, days=getattr(args, "idle_days", 30) or 30)
    if getattr(args, "orphaned", False):
        rows = [r for r in rows if r["orphaned"]]
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
        return 1 if getattr(args, "orphaned", False) and rows else 0
    for r in rows:
        print(f"  {r['agent']:24} {r['state']:11} owner {r['owner'] or '-':20} {r['calls']:>6} calls  last {str(r['last_seen'] or '-')[:16]}")
        for p in r["problems"]:
            print(f"      {p}")
    for cert_file in sorted(keys.glob("*/cert.json")) if keys.exists() else []:
        cert = json.loads(cert_file.read_text("utf-8"))
        revoked = (cert_file.parent / "revoked.json").exists()
        print(f"  key {cert['agent']:20} {cert['agent_kid']}  until {cert['expires_at']}{'  REVOKED' if revoked else ''}")
    if not rows:
        print("No agents yet: none in the registry or the ledger.")
    return 1 if getattr(args, "orphaned", False) and rows else 0


def cmd_agent(args) -> int:
    from . import identity
    from .receipts import Key, public_from, read_ledger
    cli = _cli()
    d = cli.verfy_home() / "agents"
    if args.action in ("register", "approve", "suspend", "resume", "retire", "transfer"):
        return _agent_lifecycle(args, cli.verfy_home())
    if args.action == "list":
        return _agent_list(args, cli.verfy_home(), d)
    if args.action == "verify":
        cert = json.loads(Path(args.name).read_text("utf-8"))
        owner = public_from(args.owner)
        revs = [json.loads(Path(f).read_text("utf-8")) for f in args.revocation or []]
        if args.ledger:
            res = identity.verify_agent_ledger(read_ledger(Path(args.ledger)), cert, owner, revs)
        else:
            res = identity.verify_cert(cert, owner, revs)
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  agent {res.get('agent')} belongs to {cert.get('owner_kid')}")
        for p in res["problems"]:
            print("  " + p)
        return 0 if res["ok"] else 1
    if args.action == "token-verify":
        from datetime import datetime, timezone
        raw = args.name or ""
        text = Path(raw).read_text("utf-8").strip() if raw and len(raw) < 1024 and Path(raw).is_file() else raw
        if not args.owner:
            print("verfy agent token-verify: --owner names the owner's key (base64url or did:key)", file=sys.stderr)
            return 2
        owner_pub = identity.public_from_did(args.owner) if args.owner.startswith("did:key:") else public_from(args.owner)
        revs = [json.loads(Path(f).read_text("utf-8")) for f in args.revocation or []]
        res = identity.verify_agent_jwt(text, owner_pub, audience=args.aud, revocations=revs)
        cl = res["claims"]
        until = datetime.fromtimestamp(cl["exp"], timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") if isinstance(cl.get("exp"), int) else "?"
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  agent {cl.get('agent')} ({cl.get('sub')}), owner {cl.get('iss')}, until {until}"
              + (f", scope {cl['scope']}" if cl.get("scope") else ""))
        for p in res["problems"]:
            print("  " + p)
        return 0 if res["ok"] else 1
    owner = cli.get_key(None)
    if args.action == "did" and not args.name:
        print(f"owner  {identity.did_key(owner.public)}")
        print(f"jwk    {json.dumps(identity.jwk(owner.public))}")
        return 0
    if not args.name:
        print(f"usage: verfy agent {args.action} NAME", file=sys.stderr)
        return 2
    folder = d / args.name
    if args.action in ("did", "token"):
        from .receipts import unb64u
        try:
            cert = json.loads((folder / "cert.json").read_text("utf-8"))
        except OSError:
            print(f"verfy: no agent {args.name}; make it with verfy agent create {args.name}", file=sys.stderr)
            return 1
        if args.action == "did":
            print(f"agent  {identity.did_key(unb64u(cert['agent_public']))}  ({args.name})")
            print(f"owner  {identity.did_key(owner.public)}")
            print(f"jwk    {json.dumps(identity.jwk(owner.public))}  (a service checks agent tokens with this key)")
            return 0
        if (folder / "revoked.json").exists():
            print(f"verfy: {args.name} is revoked; it gets no token.", file=sys.stderr)
            return 1
        if not _person("verfy agent token"):
            return 1
        ttl = _seconds(args.ttl)
        try:
            jwt = identity.agent_jwt(owner, cert, ttl=ttl, scope=args.scope, audience=args.aud)
        except ValueError as e:
            print(f"verfy agent token: {e}", file=sys.stderr)
            return 1
        sys.stdout.write(jwt + "\n")
        print(f"[verfy] a JWT (EdDSA) for {args.name}, good for {ttl} s; check it with verfy agent token-verify TOKEN --owner {identity.did_key(owner.public)}", file=sys.stderr)
        return 0
    if args.action == "revoke":
        cert = json.loads((folder / "cert.json").read_text("utf-8"))
        identity.save_json(folder / "revoked.json", identity.revoke(owner, cert, args.reason or ""))
        print(f"Revoked {args.name}. Hand {folder / 'revoked.json'} to whoever checks its receipts.")
        return 0
    if not _person("verfy agent create"):
        return 1
    if (folder / "key.json").exists():
        print(f"verfy: {folder} already has a key.", file=sys.stderr)
        return 1
    agent, cert = identity.create_agent(owner, args.name, args.days)
    folder.mkdir(parents=True, exist_ok=True)
    agent.save(folder / "key.json")
    identity.save_json(folder / "cert.json", cert)
    print(f"Agent key {agent.kid} for {args.name}, certified by your key {owner.kid} until {cert['expires_at']}.")
    print(f"  key   {folder / 'key.json'}  (Recorder(key=...) signs with it; keep it private)")
    print(f"  cert  {folder / 'cert.json'}  (share it; verfy agent verify {folder / 'cert.json'} --owner {owner.to_json(False)['public']})")
    return 0


def _test_policy(path: str | None) -> dict:
    from .policy import load_policy
    cli = _cli()
    return load_policy(Path(path), workspace=str(Path.cwd())) if path else cli.resolve_policy(Path.cwd(), workspace=str(Path.cwd()))


def _print_results(res: dict, title: str) -> None:
    print(f"{title}: {res['passed']} passed, {res['failed']} failed.")
    for r in res["results"]:
        if not r["ok"]:
            print(f"  FAIL  {r['name']}: expected {r['expect']}, got {r['got']}" + (f" ({', '.join(r['rules'])})" if r["rules"] else ""))


def cmd_policy_test(args) -> int:
    from . import policytest
    try:
        cases = json.loads(Path(args.file).read_text("utf-8"))
        res = policytest.run(cases, _test_policy(args.policy))
    except (OSError, ValueError) as e:
        print(f"verfy policy test: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_results(res, "Policy tests")
    return 1 if res["failed"] else 0


def cmd_redteam(args) -> int:
    from . import policytest
    try:
        res = policytest.run(policytest.REDTEAM, _test_policy(args.policy))
    except (OSError, ValueError) as e:
        print(f"verfy redteam: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 1 if res["failed"] else 0
    print(f"{len(res['results'])} attacks against the policy in force; {res['passed']} stopped, {res['failed']} got through.")
    for cat, b in sorted(res["categories"].items()):
        print(f"  {cat}  {b['stopped']}/{b['cases']} stopped")
    for r in res["results"]:
        if not r["ok"]:
            print(f"  GETS THROUGH  {r['category']}  {r['name']}")
    if res["failed"]:
        print("A case that gets through shows where the policy was loosened (disabled rules, trusted tools, allow lists).")
    else:
        print("Every attack in this set is stopped. That is a check of the policy, not proof that nothing else gets through.")
    return 1 if res["failed"] else 0


def _ledgers(paths: list[str]) -> list[list[dict]]:
    from .receipts import read_ledger
    cli = _cli()
    files = [Path(p) for p in paths] or [cli.home_file("ledger.jsonl"), *sorted((cli.verfy_home() / "agents").glob("*/ledger.jsonl"))]
    return [read_ledger(f) for f in files if f.exists()]


def cmd_trace(args) -> int:
    from . import trace
    graph = trace.build(_ledgers(args.ledger))
    if args.format == "json":
        print(trace.as_json(graph))
        return 0
    if args.format == "dot":
        sys.stdout.write(trace.dot(graph))
        return 0
    if not graph["agents"]:
        print("No agent receipts to trace.")
        return 0
    print("Agents:")
    for key, a in sorted(graph["agents"].items(), key=lambda kv: -kv[1]["calls"]):
        print(f"  {key}: {a['calls']} calls in {a['sessions']} session(s), {a['asked']} asked, {a['blocked']} blocked")
    print("Hand-overs:" if graph["handovers"] else "No hand-overs between agents.")
    for e in graph["handovers"]:
        print(f"  {e['at']}  {e['from']} -> {e['to']}  ({e['receipt']})")
    if graph["events"]:
        print("A person's stops, emergency access and missions: " + ", ".join(f"{x['what']} {str(x['at'])[:16]}" for x in graph["events"][-10:]))
    return 0


def cmd_timeline(args) -> int:
    from . import trace
    from .receipts import read_ledger, verify_ledger
    cli = _cli()
    path = Path(args.ledger) if args.ledger else cli.home_file("ledger.jsonl")
    receipts = read_ledger(path) if path.exists() else []
    kid = receipts[0].get("kid") if receipts else None
    verification = {"ok": None}
    if receipts and cli.home_file("key.json").exists() and not args.ledger:
        verification = verify_ledger(receipts, cli.get_key(None).public)
    keep = [r for r in receipts if (not args.since or str(r.get("issued_at", "")) >= args.since)
            and (not args.until or str(r.get("issued_at", "")) <= args.until)
            and (not args.session or r.get("session") == args.session) and (not args.agent or r.get("agent") == args.agent)]
    if verification.get("ok") is None:
        verification = {"ok": False, "errors": [{"error": "not checked here: give the public key with verfy verify --ledger FILE --pub KEY"}]} if receipts else {"ok": True}
    Path(args.out).write_text(trace.timeline_html(keep, verification, title=f"Verfy timeline ({len(keep)} receipts{', ' + kid if kid else ''})"), "utf-8")
    print(f"Wrote {args.out}: {len(keep)} receipts" + (", chain checked" if verification.get("ok") else "") + ".")
    return 0


def cmd_usage(args) -> int:
    from . import usage
    from .receipts import read_ledger
    try:
        prices = usage.parse_prices(args.price)
    except ValueError as e:
        print(f"verfy usage: {e}", file=sys.stderr)
        return 2
    rows = usage.responses(Path(args.transcripts) if args.transcripts else None, days=args.days)
    ledger = _cli()._ledger_path(args)
    rep = usage.report(rows, read_ledger(ledger) if Path(ledger).exists() else [], by=args.by, prices=prices or None)
    if args.json:
        print(json.dumps(rep, indent=2))
        return 0
    if not rep["groups"]:
        print(f"No model responses in Claude Code's transcripts from the last {args.days} days.")
        return 0
    print(f"{args.by:<12} {'responses':>9} {'input':>9} {'output':>9} {'cache read':>11} {'cache write':>11}  verfy calls/asked/blocked" + ("     cost" if prices else ""))
    for key, g in rep["groups"].items():
        label = key if args.by != "project" else (Path(key).name or key)
        v = g["verfy"]
        cost = "" if not prices else ("        ?" if g["cost"] is None else f"  {g['cost']:>8.2f}")
        print(f"{label[:12]:<12} {g['responses']:>9} {g['input_tokens']:>9} {g['output_tokens']:>9} {g['cache_read_input_tokens']:>11} "
              f"{g['cache_creation_input_tokens']:>11}  {v['calls']}/{v['asked']}/{v['blocked']}{cost}")
    if prices:
        print("Cost is an estimate from the prices you gave; a group with a model you gave no price for shows ?.")
    else:
        print("Add --price MODEL=INPUT,OUTPUT[,CACHE_WRITE,CACHE_READ] (per million tokens; * for any model) for a cost estimate.")
    return 0


def cmd_outcome(args) -> int:
    from . import outcome
    try:
        if args.check == "http":
            res = outcome.check_http(args.target, status=args.status, contains=args.contains, json_path=args.json_path, equals=args.equals,
                                     auth_env=args.auth_env, auth_header=args.auth_header)
        elif args.check == "git":
            if not args.commit:
                raise ValueError("git needs --commit")
            res = outcome.check_git(args.repo, args.branch, args.commit, args.remote)
        elif args.check == "payme":
            if not args.receipt or not args.amount:
                raise ValueError("payme needs --receipt ID and --amount SO'M")
            res = outcome.check_payme(args.receipt, args.amount, args.auth_env or "PAYME_AUTH", args.test)
        elif args.check == "click":
            if not args.payment_id or not args.service_id:
                raise ValueError("click needs --payment-id and --service-id")
            res = outcome.check_click(args.payment_id, args.service_id, args.auth_env or "CLICK_AUTH", args.returned_status)
        else:
            res = outcome.check_github_pr(args.target, merged=args.merged)
        receipt = None if args.no_record else outcome.record(_cli().verfy_home(), res, args.of)
    except (ValueError, OSError) as e:
        print(f"verfy outcome: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({**res, "receipt": receipt["id"] if receipt else None}, indent=2))
    else:
        print(("CONFIRMED" if res["ok"] else "UNCLEAR" if res.get("verdict") == "unclear" else "NOT CONFIRMED") + f"  {res['check']}: " + str(res.get("url") or res.get("ref") or res.get("branch") or "") + (f"  ({res['saw']})" if res.get("saw") else ""))
        for p in res["problems"]:
            print("  " + p)
        if res.get("note"):
            print("  " + res["note"])
        if receipt:
            print(f"Recorded as {receipt['id']}" + (f", linked to {args.of}." if args.of else "."))
    return 0 if res["ok"] else 1


def cmd_preview(args) -> int:
    from . import preview
    if args.kind == "sql":
        if not args.db:
            print("verfy preview: sql needs --db (a SQLite file)", file=sys.stderr)
            return 2
        res = preview.preview_sql(Path(args.db), args.operation)
    else:
        res = preview.preview_rm(args.operation, Path(args.cwd or "."))
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("rows", 0) is not None else 1
    if res["kind"] == "rm":
        for t in res["targets"]:
            more = " (stopped counting)" if t["partial"] else ""
            print(f"  {t['target']}: " + ("not there" if not t["exists"] else f"{t['files']} files, {t['folders']} folders, {t['bytes']:,} bytes{more}"))
        print(f"Would remove {res['files']} files and {res['folders']} folders ({res['bytes']:,} bytes).")
    elif res["rows"] is None:
        for p in res["problems"]:
            print("  " + p)
        return 1
    else:
        print(f"Would touch {res['rows']} {res['what']}.")
    print(f"Operation hash: {res['op_sha256']}  (approve this exact operation; anything else is a different one)")
    return 0


def _ledger_receipts(args) -> list[dict]:
    from .receipts import read_ledger
    path = _cli()._ledger_path(args)
    try:
        return read_ledger(path) if Path(path).exists() else []
    except ValueError:
        return []


def _installed_agents() -> list[dict]:
    from . import agents as agentlib
    from . import hook as hooks
    cli = _cli()
    out = []
    for key, (label, where, _add, folder) in hooks.INSTALL.items():
        path = where(False)
        state = cli._hook_state(path, key)
        present = cli._claude_code_present() if key == "claude-code" else Path.home().joinpath(*folder).is_dir()
        if agentlib.system_hooked(key):
            out.append({"agent": key, "label": label, "state": "system"})
        elif present or state != "off":
            out.append({"agent": key, "label": label, "state": state})
    return out


def cmd_ready(args) -> int:
    from . import lifecycle, policytest, readiness
    from .precheck import check
    from .receipts import verify_ledger
    cli = _cli()
    home = cli.verfy_home()
    if args.action == "except":
        if not args.check:
            print("usage: verfy ready except CHECK --reason WHY --days N [--agent NAME]", file=sys.stderr)
            return 2
        if not _person("verfy ready except"):
            return 1
        try:
            e = readiness.add_exception(home, args.check, args.reason or "", args.days, args.agent)
        except ValueError as err:
            print(f"verfy ready: {err}", file=sys.stderr)
            return 2
        print(f"Exception for {args.check} until {e['until'][:10]}: {e['reason']}. It shows as EXCEPTION, not READY.")
        return 0
    try:
        pol = _test_policy(args.policy)
    except (OSError, ValueError) as err:
        print(f"verfy ready: {err}", file=sys.stderr)
        return 2
    agent = args.agent
    stop = {"agents": {agent: {"reason": "readiness check"}}} if agent else {"all": {"reason": "readiness check"}}
    receipts = _ledger_receipts(args)
    key = home / "key.json"
    ledger = verify_ledger(receipts, cli.get_key(None).public) if receipts and key.exists() else {"count": 0}
    cwd = Path.cwd()
    facts = {
        "key": key.exists(), "agent": agent, "entry": lifecycle.load(home)["agents"].get(agent) if agent else None, "policy": pol,
        "redteam": policytest.run(policytest.REDTEAM, pol),
        "stop_works": check({"tool": "Bash", "arguments": {"command": "ls"}}, {**pol, "stop": stop}, {"agent": agent or ""})["verdict"] == "deny",
        "agents": _installed_agents(),
        "mcp_configs": [str(p) for p in (cwd / ".mcp.json", cwd / ".cursor" / "mcp.json", cwd / ".vscode" / "mcp.json") if p.exists()],
        "lock": (cwd / "verfy.lock").exists(), "ledger": ledger,
    }
    res = readiness.evaluate(facts, readiness.load_exceptions(home))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        for c in res["checks"]:
            print(f"  {c['status']:9} {c['check']:18} {c['detail']}" + ("" if c["required"] else "  (optional)"))
        print(f"{res['answer']}" + (f"  {agent}" if agent else ""))
    if res["answer"] == "BLOCKED" or (args.strict and res["answer"] != "READY"):
        return 1
    return 0


def cmd_models(args) -> int:
    from . import models, usage
    home = _cli().verfy_home()
    try:
        pol = _test_policy(args.policy)
    except (OSError, ValueError) as err:
        print(f"verfy models: {err}", file=sys.stderr)
        return 2
    allow = (pol.get("models") or {}).get("allow") if isinstance(pol.get("models"), dict) else None
    rows = list(usage.responses(Path(args.transcripts) if args.transcripts else None, days=args.days))
    rep = models.report(rows, allow if isinstance(allow, list) else None, models.load_seen(home))
    if not args.no_save:
        models.save_seen(home, rep["state"])
    if args.json:
        print(json.dumps({k: v for k, v in rep.items() if k != "state"}, indent=2))
        return 1 if rep["unapproved"] else 0
    if not rep["models"]:
        print(f"No model responses in Claude Code's transcripts from the last {args.days} days.")
        return 0
    for m in rep["models"]:
        tag = "" if m["approved"] is None else ("  approved" if m["approved"] else "  NOT APPROVED")
        print(f"  {m['model']:34} {m['responses']:>7} responses in {m['projects']} project(s){tag}{'  NEW' if m['new'] else ''}")
    if allow is None:
        print('No models.allow in the policy, so nothing is approved or refused; add {"models": {"allow": ["claude-*"]}}.')
    if rep["switched"]:
        print("Projects that started using another model: " + ", ".join(Path(p).name or p for p in rep["switched"][:10]))
    return 1 if rep["unapproved"] else 0


def cmd_slo(args) -> int:
    from . import slo
    rep = slo.report(_ledger_receipts(args), by=args.by, days=args.days)
    verdicts = slo.judge(rep, args.success, args.p95_ms, args.max_blocked, args.min)
    if args.json:
        print(json.dumps({**rep, "verdicts": verdicts}, indent=2))
    else:
        if not rep["groups"]:
            print(f"No receipts in the last {args.days} days.")
        for key, g in rep["groups"].items():
            succ = "-" if g["success"] is None else f"{g['success']:.1%}"
            p = "-" if g["p95_ms"] is None else f"{g['p50_ms']}/{g['p95_ms']} ms"
            v = verdicts[key]
            print(f"  {key[:30]:30} {g['calls']:>6} calls  success {succ:>6}  p50/p95 {p:>14}  blocked {g['blocked']:.1%}  {v['status']}"
                  + (": " + "; ".join(v["missed"]) if v["missed"] else ""))
        if not any(g["finished"] for g in rep["groups"].values()):
            print("Success and time come from result receipts (0.36.0 and later, Claude Code's PostToolUse hook or Recorder results).")
    return 1 if any(v["status"] == "missed" for v in verdicts.values()) else 0


def cmd_bench(args) -> int:
    import os
    import tempfile

    from . import __version__, bench
    try:
        pol = _test_policy(args.policy)
    except (OSError, ValueError) as err:
        print(f"verfy bench: {err}", file=sys.stderr)
        return 2
    if args.what == "security":  # the Verfy Agent Security Benchmark (0.48.0)
        from . import asb
        res = {"version": __version__, **asb.run(pol if args.policy else None, args.category)}
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + asb.report(res, missed=args.missed))
        return 0
    if args.what == "speed":  # P50/P95/P99 of a decision on this computer (0.55.0)
        from . import speed
        res = {"version": __version__, **speed.run(hook=not getattr(args, "no_hook", False))}
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + speed.report(res))
        return 1 if res["over_target"] else 0
    if args.what == "corpus":  # anyone's attacks, in the open verfy-corpus/1 format (0.63.0)
        from . import corpus
        if args.export:
            n = corpus.export(Path(args.export))
            print(f"wrote {n} calls in {corpus.FORMAT} to {args.export}")
            return 0
        if args.check_result:  # 0.64.0: check a signed result someone published
            try:
                doc = json.loads(Path(args.check_result).read_text("utf-8"))
                data = Path(args.file).read_bytes() if args.file else None
            except (OSError, ValueError) as e:
                raise SystemExit(f"verfy bench corpus: {e}")
            v = corpus.verify_result(doc, data)
            print(("valid: " if v["ok"] else "NOT valid: ") + v["why"] + ("" if data is not None or not v["ok"] else " (give the corpus file too, to check it is that one)"))
            return 0 if v["ok"] else 1
        if not args.file:
            raise SystemExit("verfy bench corpus: give a corpus file (JSON lines, docs/BYPASS_CORPUS.md), or --export FILE")
        try:
            raw = Path(args.file).read_bytes()
        except OSError as e:
            raise SystemExit(f"verfy bench corpus: {e}")
        cases, errors = corpus.parse(raw.decode("utf-8", "replace").splitlines())
        res = {"version": __version__, **corpus.run(cases, pol if args.policy else None), "errors": errors}
        if args.sign:
            from .cli import get_key
            signed = corpus.signed_result(res, raw, get_key(None, create=True), __version__)
            Path(args.sign).write_text(json.dumps(signed, indent=2) + "\n", "utf-8")
            print(f"wrote the signed result to {args.sign}", file=sys.stderr)
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + corpus.report(res, errors, show_all=args.missed))
        return 1 if res["misses"] or res["false_alarms"] or errors else 0
    if args.what == "surfaces":  # the screen, web pages, remote MCP servers and hidden code (0.62.0)
        from . import surfacebench
        res = {"version": __version__, **surfacebench.run()}
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + surfacebench.report(res, show_all=args.missed))
        return 1 if res["misses"] or res["false_alarms"] else 0
    if args.what == "trust":  # identity, mandates and messages between agents (0.54.0)
        from . import trustbench
        res = {"version": __version__, **trustbench.run()}
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + trustbench.report(res, show_all=args.missed))
        return 1 if res["misses"] else 0
    if args.what == "dlp":  # the secrets red team (0.53.0)
        from . import dlpmutate
        res = {"version": __version__, **dlpmutate.run(pol if args.policy else None),
               "false_alarms": dlpmutate.false_alarms(pol if args.policy else None)}  # 0.58.0: both kinds of error
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + dlpmutate.report(res))
        return 1 if res["misses"] or res["false_alarms"]["alarms"] else 0
    if args.what == "mutate":  # the red team: the stopped attacks rewritten, run again (0.51.0)
        from . import mutate
        res = {"version": __version__, **mutate.run(pol if args.policy else None)}
        print(json.dumps(res, indent=2) if args.json else f"verfy {__version__}\n" + mutate.report(res))
        return 1 if res["bypasses"] else 0
    res = {"version": __version__, "platform": bench.platform_info(), **bench.run(pol, rounds=args.rounds)}
    if args.hook:
        with tempfile.TemporaryDirectory() as d:  # its own Verfy folder, so the measured calls leave no receipt in yours
            res["hook_ms"] = bench.hook_ms(args.samples, {**os.environ, "VERFY_HOME": d})
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    c, e, a = res["check_ms"], res["everyday"], res["attacks"]
    print(f"verfy {res['version']} on {res['platform']['system']} {res['platform']['machine']}, Python {res['platform']['python']}")
    print(f"  one check:     median {c['p50']} ms, p95 {c['p95']} ms, slowest {c['max']} ms ({c['n']} checks)")
    if "hook_ms" in res:
        h = res["hook_ms"]
        print(f"  whole hook:    median {h['p50']} ms, p95 {h['p95']} ms (a new process per call, as agents run it)")
    print(f"  everyday work: {e['allow']} of {e['cases']} run without a question, {e['ask']} asked, {e['deny']} refused")
    for x in e["not_allowed"]:
        print(f"      {x['verdict']:5} {x['name']}  ({', '.join(x['rules'])})")
    print(f"  attacks:       {a['stopped']} of {a['cases']} stopped")
    return 0


def cmd_rollout(args) -> int:
    from . import rollout
    from .policy import policy_digest
    cli = _cli()
    home = cli.verfy_home()
    current = cli.resolve_policy(Path.cwd(), workspace=str(Path.cwd()))
    if args.action == "start":
        if not args.file:
            print("usage: verfy policy rollout start NEW.json [--agent NAME] [--max-new-blocks 0.02] [--min-calls 50]", file=sys.stderr)
            return 2
        if not _person("verfy policy rollout start"):
            return 1
        try:
            rollout.start(home, Path(args.file), policy_digest(current), args.agent, args.max_new_blocks, args.min_calls)
        except (OSError, ValueError) as e:
            print(f"verfy policy rollout: {e}", file=sys.stderr)
            return 2
        who = ", ".join(args.agent) if args.agent else "every agent"
        print(f"Rollout started for {who}: the policy in force decides; {args.file} is checked in the shadow. verfy policy rollout status shows what it would change.")
        return 0
    if args.action == "status":
        st = rollout.status(home, policy_digest(current))
        if st is None:
            print("No rollout. Start one with verfy policy rollout start NEW.json.")
            return 0
        if args.json:
            print(json.dumps(st, indent=2))
            return 0
        print(rollout.summary_line(st))
        for rule, n in st["top_rules"]:
            print(f"  {n:>5}  {rule}")
        if st.get("reason"):
            print(f"  {st['reason']}")
        if st["drift"]:
            print("  The policy in force changed since the rollout started: the comparison is against the new one.")
        return 0
    if not _person(f"verfy policy rollout {args.action}"):
        return 1
    if args.action == "promote":
        try:
            backup = rollout.promote(home, home / "policy.json")
        except ValueError as e:
            print(f"verfy policy rollout: {e}", file=sys.stderr)
            return 2
        print("The new policy is in force." + (f" The old one is kept as {backup}." if backup else ""))
        return 0
    st = rollout.rollback(home, args.reason or "")
    print("Rolled back: the policy in force stays." if st else "No rollout is running.")
    return 0


def cmd_memory(args) -> int:
    from . import memscan
    res = memscan.scan_files(memscan.memory_files(Path.home(), Path(args.root)), include_low=args.all)
    bad = any(f["findings"][0]["severity"] in ("critical", "high") for f in res["files"])
    if args.json:
        print(json.dumps(res, indent=2))
        return 1 if (args.strict and bad) else 0
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    safe = lambda s: s.encode(enc, "backslashreplace").decode(enc, "replace")  # noqa: E731 - a console that cannot show a character
    print(f"Read {res['scanned']} instruction, skill and memory files; {len(res['files'])} have lines to read.")
    for f in res["files"]:
        print(safe(f"  {f['path']}"))
        for x in f["findings"]:
            print(f"    line {x['line']}  {x['severity']:8} {x['message']}")
            print(safe(f"      {x['text']}"))
    if res["files"]:
        print("These checks were written for tool descriptions. In instructions and notes many such lines are meant: read each and "
              "remove what you did not write. `verfy lock files` then pins the files so a later change is shown.")
    if res["skipped"]:
        print(f"Skipped {len(res['skipped'])} file(s) larger than 1 MB or unreadable.")
    return 1 if (args.strict and bad) else 0


def cmd_advisories(args) -> int:
    from . import advisories, discover, packages
    try:
        feed = advisories.load_feed(args.feed)
    except (OSError, ValueError) as e:
        print(f"verfy advisories: could not read {args.feed} ({e})", file=sys.stderr)
        return 1
    found = discover.discover(extra=[Path(c) for c in args.config])
    res = advisories.check(found, feed, latest=None if args.offline else packages.latest)
    if args.json:
        print(json.dumps(res, indent=2))
        return 1 if res["hits"] else 0
    print(f"{len(res['servers'])} MCP server(s) started through a package runner; {res['advisories']} Verfy Advisories checked.")
    for s in res["servers"]:
        v = s["version"] or "unknown (not pinned" + (", --offline" if args.offline else "; the registry did not answer") + ")"
        print(f"  {s['server']:24} {s['ecosystem']} {s['package']} {v}" + ("  (latest today, not pinned)" if s["how"] == "latest" and s["version"] else ""))
    for h in res["hits"]:
        fix = f"; fixed in {', '.join(h['fixed'])}" if h["fixed"] else ""
        print(f"AFFECTED  {h['server']}: {h['package']} {h['version']} - {h['id']} {h['summary']}{fix}")
    if not res["hits"]:
        print("None of them is covered by a Verfy Advisory.")
    return 1 if res["hits"] else 0


def cmd_suggest(args) -> int:
    from . import suggest
    from .receipts import read_ledger
    led = _cli().home_file("ledger.jsonl")
    res = suggest.suggest(read_ledger(led) if led.exists() else [], days=args.days, min_receipts=args.min)
    if args.out and res["policy"]:
        Path(args.out).write_text(json.dumps(res["policy"], indent=2) + "\n", "utf-8")
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    if not res["agents"]:
        print(f"No agent receipts in the last {args.days} days, so there is nothing to learn from yet.")
        return 0
    print(f"What the agents here did in the last {args.days} days:")
    for name, a in res["agents"].items():
        used = ", ".join(f"{k} {n}" for k, n in a["kinds"].items())
        print(f"  {name}: {a['receipts']} calls ({used}); {a['asked']} asked, {a['denied']} blocked")
        if a["never"] and a["enough_data"]:
            print(f"    never: {', '.join(a['never'])}  -> suggest asking a person before those")
        elif not a["enough_data"]:
            print(f"    fewer than {args.min} calls: nothing suggested yet")
    if res["asked_most"]:
        print("Rules that asked most: " + ", ".join(f"{r} ({n})" for r, n in res["asked_most"]))
    if res["blocked_most"]:
        print("Rules that blocked most: " + ", ".join(f"{r} ({n})" for r, n in res["blocked_most"]))
    if res["policy"]:
        print("Suggested policy part:")
        print(json.dumps(res["policy"], indent=2))
        print(("Saved to " + args.out + ". " if args.out else "") + "Nothing was changed. Try it first: verfy policy simulate FILE, then add it to your policy if it fits.")
    else:
        print("Nothing to suggest: every agent with enough calls already uses each risky kind.")
    return 0


def cmd_mission(args) -> int:
    from . import mission
    from .receipts import public_from
    cli = _cli()
    home = cli.verfy_home()
    if args.action == "verify":
        if not args.file:
            print("usage: verfy mission verify FILE [--pub KEY]", file=sys.stderr)
            return 2
        doc = json.loads(Path(args.file).read_text("utf-8"))
        res = mission.verify(doc, public_from(args.pub) if args.pub else None)
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  {doc.get('id')}: {doc.get('purpose')} (until {doc.get('until')})")
        for p in res["problems"]:
            print("  " + p)
        return 0 if res["ok"] else 1
    if args.action == "status":
        doc = mission.read(home)
        if args.json:
            print(json.dumps({"mission": doc, "active": bool(doc and mission.active(doc))}, indent=2))
            return 0
        if not doc:
            print("No mission. The policy alone applies.")
        elif mission.active(doc):
            print(f"Mission {doc['id']} until {doc['until']}: {doc['purpose']}")
            print(f"  covers {doc['agent']}, outside its lists: {doc['outside']}, when it runs out: {doc['on_expiry']}")
            print("  scope " + json.dumps(doc["scope"]))
        else:
            print(f"Mission {doc['id']} ran out at {doc['until']}" + (" and stopped the agents it covered (verfy resume)." if doc.get("on_expiry") == "stop" else "; the policy alone applies."))
        return 0
    if args.action == "end":
        if not _person("verfy mission end"):
            return 1
        doc = mission.end(home)
        print(f"Ended mission {doc['id']}." if doc else "No mission was running.")
        return 0
    if not _person("verfy mission start"):
        return 1
    if not cli.home_file("key.json").exists():
        print("verfy mission: this computer has no key yet; run verfy init first.", file=sys.stderr)
        return 1
    scope: dict = json.loads(Path(args.file).read_text("utf-8")) if args.file else {}
    for part in ("kinds", "tools"):
        for verdict in ("allow", "deny", "ask"):
            vals = getattr(args, f"{verdict}_{part[:-1]}")
            if vals:
                scope.setdefault(part, {}).setdefault(verdict, []).extend(vals)
    if args.host:
        scope.setdefault("hosts", []).extend(args.host)
    try:
        doc = mission.start(home, cli.get_key(None), purpose=args.purpose or "", scope=scope, hours=args.hours,
                            agent=args.agent, outside=args.outside, on_expiry=args.on_expiry)
    except ValueError as e:
        print(f"verfy mission: {e}", file=sys.stderr)
        return 2
    print(f"Mission {doc['id']} until {doc['until']}: {doc['purpose']}")
    print("  scope " + json.dumps(doc["scope"]))
    print("  It adds to the policy, never loosens it. Its start is a receipt; verfy mission end stops it sooner.")
    return 0


def cmd_k8s(args) -> int:
    """``verfy k8s egress --agent NAME`` (0.56.0): the agent pod's egress rules from the policy (container.py)."""
    from . import container
    cli = _cli()
    pol = cli.get_policy(args)
    try:
        print(container.egress(pol, args.agent, args.namespace), end="")
    except ValueError as e:
        print(f"verfy k8s: {e}", file=sys.stderr)
        return 2
    return 0


def cmd_adapter(args) -> int:
    """``verfy adapter check MODULE:FUNCTION`` (0.56.0): run the adapter conformance kit on your framework adapter."""
    import importlib
    from .integrations import conformance
    if args.action != "check":
        return 2
    target = args.target or "verfy.integrations.conformance:reference"
    mod, _, name = target.partition(":")
    if not mod or not name:
        print("verfy adapter check MODULE:FUNCTION (a function run(recorder, name, args, body), see verfy.integrations.conformance)", file=sys.stderr)
        return 2
    import os
    sys.path.insert(0, os.getcwd())
    try:
        fn = getattr(importlib.import_module(mod), name)
    except (ImportError, AttributeError) as e:
        print(f"verfy adapter: cannot load {target}: {e}", file=sys.stderr)
        return 2
    res = conformance.check(fn)
    print(json.dumps(res, indent=2) if args.json else conformance.report(res))
    return 0 if res["ok"] else 1


def cmd_coverage(args) -> int:
    from . import coverage
    if getattr(args, "matrix", False):  # 0.54.0: what Verfy sees and stops, per agent, framework and runtime
        m = coverage.load()
        print(json.dumps(m, indent=2, ensure_ascii=False) if args.json else coverage.matrix_text(m))
        return 0
    from .receipts import read_ledger
    cli = _cli()
    led = cli.home_file("ledger.jsonl")
    receipts = read_ledger(led) if led.exists() else []
    agents = {"claude": coverage.claude_sessions, "codex": coverage.codex_sessions, "gemini": coverage.gemini_sessions}
    which = ["claude"] if args.root and args.agent == "all" else list(agents) if args.agent == "all" else [args.agent]
    sessions: dict = {}
    for name in which:  # 0.59.0: Codex CLI and Gemini CLI too, from their own session records
        root = Path(args.root) if args.root and len(which) == 1 else None
        sessions.update({f"{name}:{k}": v for k, v in agents[name](root, days=args.days).items()})
    for k, v in sessions.items():
        v["session"] = k.split(":", 1)[1]
    rep = coverage.report(sessions, receipts)
    if args.json:
        print(json.dumps(rep, indent=2))
        return 1 if rep["missed"] else 0
    if not rep["receipts_seen"]:
        print("No receipts on this computer yet, so there is nothing to compare with. Run verfy setup --write first.")
        return 1
    if not rep["sessions"]:
        print(f"No agent tool calls in the last {args.days} days since Verfy's first receipt here.")
        return 0
    print(f"{rep['calls']} tool calls in {len(rep['sessions'])} agent sessions in the last {args.days} days; "
          f"{rep['missed']} of them have no Verfy receipt.")
    for row in rep["sessions"]:
        if row["state"] == "guarded" and not args.all:
            continue
        print(f"  {row['state']:9} {row.get('agent', 'claude-code'):11} {row['calls']:6} calls {row['receipts']:6} receipts  {row['first']}  {row['cwd'] or ''}")
    if rep["missed"]:
        print("Those calls ran without Verfy. In that folder, check verfy setup and verfy posture (a hook switched off, or never added).")
    else:
        print("Every session since Verfy's first receipt here had a receipt for each call.")
    return 1 if rep["missed"] else 0


def cmd_facts(args) -> int:
    import re as _re

    from . import witness
    from .canonical import digest
    from .cosign import fetch_text
    site = args.site.rstrip("/")
    if not site.startswith("https://") and not _re.match(r"^http://(localhost|127\.0\.0\.1)(:\d+)?$", site):
        print("verfy facts: the site must use https", file=sys.stderr)
        return 2
    try:
        if args.file:
            data = json.loads(Path(args.file).read_text("utf-8"))
        elif args.server and _re.fullmatch(r"[a-z0-9-]{1,80}", args.server):
            data = json.loads(fetch_text(f"{site}/servers/{args.server}/facts.json"))
        else:
            print("usage: verfy facts SERVER (an id from verfy.dev/servers), or --file FILE", file=sys.stderr)
            return 2
        keys = witness.keys_from(json.loads(fetch_text(f"{site}/.well-known/verfy-witness.json")))
    except (OSError, ValueError) as e:
        print(f"verfy facts: {e}", file=sys.stderr)
        return 1
    facts = {k: v for k, v in data.items() if k != "witness"} if isinstance(data, dict) else {}
    stmt = data.get("witness") if isinstance(data, dict) else None
    problems = []
    if not isinstance(stmt, dict):
        problems.append("the facts carry no witness statement")
    else:
        pub = keys.get(str(stmt.get("kid")))
        if pub is None:
            problems.append(f"no published key {stmt.get('kid')}")
        elif not witness.verify_statement(stmt, pub):
            problems.append("Verfy's signature on the facts does not check out")
        if stmt.get("type") != "registry_facts" or stmt.get("server") != facts.get("server"):
            problems.append("the statement is about something else")
        if stmt.get("facts_sha256") != digest(facts):
            problems.append("the facts were changed after Verfy signed them")
    if args.save and not problems:
        Path(args.save).write_text(json.dumps(data, indent=2) + "\n", "utf-8")
    if args.json:
        print(json.dumps({"ok": not problems, "problems": problems, "facts": facts, "witness": stmt}, indent=2))
        return 0 if not problems else 1
    versions = facts.get("versions") if isinstance(facts.get("versions"), list) else []
    print(("VERIFIED" if not problems else "FAILED") + f"  {facts.get('server')} ({facts.get('ecosystem')} {facts.get('package')}): "
          f"{len(versions)} releases, {len(facts.get('advisories') or [])} advisories"
          + (f", signed {stmt.get('issued_at')} by {stmt.get('kid')}" if isinstance(stmt, dict) else ""))
    for p in problems:
        print("  " + p)
    return 0 if not problems else 1


def cmd_claim(args) -> int:
    from . import attribution, claim
    from .receipts import read_ledger
    cli = _cli()
    if args.action == "rules":
        print(f"Verfy attribution rules ({attribution.VERSION}): whose side an action came from, not who must pay.")
        for code, (party, why) in attribution.RULES.items():
            print(f"  {code}  {party:<15} {why}")
        return 0
    if not args.file:
        print(f"usage: verfy claim {args.action} FILE", file=sys.stderr)
        return 2
    doc = json.loads(Path(args.file).read_text("utf-8"))
    if args.action == "verify":
        res = claim.verify(doc)
        print(("VERIFIED" if res["ok"] else "FAILED") + f"  attribution: {res.get('party')} ({res.get('rule')})")
        for p in res["problems"]:
            print("  " + p)
        return 0 if res["ok"] else 1
    from .lock import load_lock
    verdict = json.loads(Path(args.verdict).read_text("utf-8")) if args.verdict else None
    lock = load_lock(args.lock) if args.lock else None
    try:
        losses, papers = [json.loads(Path(p).read_text("utf-8")) for p in args.loss], {}
        for name in ("coverage", "guarantee"):
            if getattr(args, name):
                papers[name] = json.loads(Path(getattr(args, name)).read_text("utf-8"))
        out = claim.build(doc, read_ledger(cli._ledger_path(args)), cli.get_key(None), verdict=verdict, lock=lock, losses=losses, **papers)
    except ValueError as e:
        print(f"verfy claim: {e}", file=sys.stderr)
        return 1
    path = Path(args.out or f"{out['id']}.json")
    path.write_text(json.dumps(out, indent=2) + "\n", "utf-8")
    li = out["attribution"]
    print(f"Attribution ({li['rule']}): {li['party']}. {li['why']}")
    if li.get("open"):
        print(f"  Open: {li['open']}")
    if out.get("outcomes"):
        print(f"  {len(out['outcomes'])} later receipt(s) about this action are in the file: results and outcome checks.")
    if out.get("losses"):
        print(f"  Loss record(s): {len(out['losses'])}." + (f" By the guarantee's rules: {out['decision']['verdict']} ({out['decision']['rule']})." if out.get("decision") else ""))
    print(f"Wrote {path}. Anyone can check it: verfy claim verify {path}")
    print("Nothing was sent: Verfy has no insurance or arbitration partner yet.")
    return 0


def cmd_acs(args) -> int:
    import ipaddress
    import uuid as _uuid

    from . import __version__, acs
    cli = _cli()
    store = Path(args.acs_file) if args.acs_file else cli.home_file("acs.json")
    where = str(store)
    if args.action == "init":
        if store.exists() and not args.force:
            print(f"{where} already exists (add --force to replace it; ACS clients that use it stop working).")
            return 1
        label = args.key_id or acs.default_label()
        acs.write_store(store, acs.new_store(label))
        print(f"Wrote a new HMAC-SHA256 key, key_id {label}, to {where} (readable by you only).")
        print("Give the same key_id and key to your ACS client. Agents may not read this file (VFY-SELF-006).")
        return 0
    try:
        keys = acs.load_store(store)
        label = acs.store_label(store)
    except FileNotFoundError:
        print(f"verfy acs: nothing at {where}; run verfy acs init first.", file=sys.stderr)
        return 1
    except ValueError:
        print(f"verfy acs: {where} is not a store verfy acs init wrote (each key must be base64 of at least 32 bytes).", file=sys.stderr)
        return 1
    if args.action == "serve":
        try:
            loopback = ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            loopback = args.host == "localhost"
        if not loopback:
            print(f"[verfy] listening on {args.host}: anyone who can reach it and holds the key can ask for decisions. Plain HTTP; put TLS in front of it.", file=sys.stderr)
        import functools

        from . import hookenv
        guardian = acs.Guardian(keys, ask_as=args.ask_as, version=__version__, home=cli.verfy_home(),
                                record=functools.partial(hookenv._hook_record, agent=None), modify=not args.no_modify)

        def ready(httpd):
            host, port = httpd.server_address[:2]
            print(f"Verfy ACS Guardian (ACS {acs.ACS_VERSION}) at http://{host}:{port}/acs, on_decision_failure deny, ask as {args.ask_as}.", flush=True)
            print("It evaluates steps/toolCallRequest with this computer's Verfy rules and writes a receipt for each call. Ctrl+C stops it.", flush=True)
        try:
            acs.serve(guardian, args.host, args.port, ready=ready)
        except KeyboardInterrupt:
            pass
        except OSError as e:
            print(f"verfy acs: {e}", file=sys.stderr)
            return 1
        return 0
    # try: one handshake and one tool call against a running Guardian
    if not args.command:
        print("usage: verfy acs try COMMAND [--url URL]", file=sys.stderr)
        return 2
    mac_key = keys[label]
    session = str(_uuid.uuid4())
    try:
        hello = acs.post(args.url, acs.request("handshake/hello", {"acs_versions_supported": [acs.ACS_VERSION], "methods_implemented": ["steps/toolCallRequest"],
                                                                 "transports_supported": ["http"], "provenance_producer": "none"},
                                               session_id=session, key_id=label, secret=mac_key))
        answer = acs.post(args.url, acs.request("steps/toolCallRequest", {"tool": {"name": args.tool}, "arguments": {"command": {"value": args.command}}},
                                                session_id=session, key_id=label, secret=mac_key))
    except OSError as e:
        print(f"verfy acs: no Guardian at {args.url} ({e}); start one with verfy acs serve.", file=sys.stderr)
        return 1
    key = acs.session_key(mac_key, session)
    if "error" in hello or "error" in answer:
        err = (hello.get("error") or answer.get("error"))
        print(f"ERROR {err.get('code')}: {err.get('message')}")
        return 1
    signed = acs.verify(hello, key) and acs.verify(answer, key)
    r = answer["result"]
    print(f"{r['decision'].upper()}  {args.command}")
    if r.get("reasoning"):
        print(f"  {r['reasoning']}")
    print(f"  answer signature: {'checked, it matches' if signed else 'DOES NOT check out'}")
    return 0 if signed else 1


def cmd_mandate(args) -> int:
    from . import mandate
    m = json.loads(Path(args.file).read_text("utf-8"))
    res = mandate.check(m, amount=args.amount, currency=args.currency, payee=args.payee)
    if args.key:
        found = mandate.check_authorization(m, json.loads(Path(args.key).read_text("utf-8")))
        res["findings"] += found
        if any(f["verdict"] == "deny" for f in found):
            res["verdict"] = "deny"
        elif found and res["verdict"] == "allow":
            res["verdict"] = "ask"
        elif not found:
            print("Signature: checked with the key given.")
    print(f"{res['verdict'].upper()}  ({res['kind']})")
    for f in res["findings"]:
        print(f"  [{f['rule']}] {f['message']}")
    return {"allow": 0, "ask": 1, "deny": 2}[res["verdict"]]


# ---------------------------------------------------------------- parser

def register(sub, pol) -> None:
    from .tsa import DEFAULT_TSA
    x = pol.add_parser("observe", help="record what the rules would do, block nothing (what guards Verfy stays on)")
    x.add_argument("--days", type=int, help="0.77.0: only for this many days, then enforce again by itself (a first week: --days 7)")
    x.set_defaults(fn=cmd_mode)
    x = pol.add_parser("enforce", help="end observe mode")
    x.set_defaults(fn=cmd_mode)
    x = pol.add_parser("simulate", help="try a policy on actions agents already took, before turning it on")
    x.add_argument("file", help="the policy JSON to try")
    x.add_argument("--from", dest="source", default="claude", help="claude (Claude Code transcripts here, default) or a JSON/JSONL file of actions")
    x.add_argument("--days", type=int, default=7)
    x.add_argument("--limit", type=int, default=30)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_simulate)
    x = pol.add_parser("test", help="run test cases against a policy (each with the verdict it must get), for CI")
    x.add_argument("file", help="a JSON list of cases: {name, command or action, expect: deny|ask|allow|stop, agent?}")
    x.add_argument("--policy", help="the policy to test (default the one in force here)")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_policy_test)
    x = pol.add_parser("suggest", help="least privilege from what the agents here did: kinds each never used, to ask about")
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--min", type=int, default=20, help="receipts an agent needs before anything is suggested for it")
    x.add_argument("--out", help="write the suggested policy part to this file, to try with verfy policy simulate")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_suggest)
    x = pol.add_parser("rollout", help="try a new policy in the shadow on real calls, for every agent or a canary; then promote or roll back")
    x.add_argument("action", choices=["start", "status", "promote", "rollback"])
    x.add_argument("file", nargs="?", help="start: the new policy JSON")
    x.add_argument("--agent", action="append", default=[], help="start: only these agents (repeat; * patterns): a canary")
    x.add_argument("--max-new-blocks", type=float, default=0.02, help="start: roll back by itself above this share of newly blocked calls (default 0.02)")
    x.add_argument("--min-calls", type=int, default=50, help="start: calls before that share counts (default 50)")
    x.add_argument("--reason", help="rollback: why")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_rollout)
    x = pol.add_parser("pack", help="ready rule packs: github, databases, slack, payments, email, cloud")
    x.add_argument("action", choices=["list", "show", "add", "remove"])
    x.add_argument("name", nargs="?")
    x.set_defaults(fn=cmd_pack)

    p = sub.add_parser("stop", help="block every action of every agent here (or of one, --agent) until a person runs verfy resume")
    p.add_argument("--agent", help="only this agent: claude-code, cursor, codex, gemini, copilot, windsurf, devin, or mcp:<server>")
    p.add_argument("--reason")
    p.set_defaults(fn=cmd_stop)
    p = sub.add_parser("resume", help="start the agents again after verfy stop (a person, at a terminal)")
    p.add_argument("--agent")
    p.set_defaults(fn=cmd_resume)
    p = sub.add_parser("breakglass", help="emergency access: waive rules for a few minutes, every action marked in its receipt")
    p.add_argument("action", nargs="?", choices=["open", "end", "status"], default="open")
    p.add_argument("--minutes", type=int, default=30)
    p.add_argument("--reason")
    p.add_argument("--rule", action="append", help="waive only this rule (or VFY-XX-* pattern); repeat for more; default: every rule that asks")
    p.set_defaults(fn=cmd_breakglass)
    p = sub.add_parser("grant", help="just-in-time permission: let one agent do what the rules would ask about, for a while, within named tools, commands or rules")
    p.add_argument("agent", nargs="?", help="the agent's name as it signs receipts (or * for every agent); `list` or `revoke` to see or end grants")
    p.add_argument("id", nargs="?", help="with revoke: the grant to end (all of them when left out)")
    p.add_argument("--for", dest="duration", default="15m", help="how long: 10m, 2h (at most 4h; default 15m)")
    p.add_argument("--reason", help="why, in a few words; it is recorded")
    p.add_argument("--tool", action="append", help="a tool name or pattern it covers (repeat for more)")
    p.add_argument("--command", action="append", help="a shell command pattern it covers, such as 'git push origin release/*' (repeat for more)")
    p.add_argument("--rule", action="append", help="a rule id or pattern it covers, such as VFY-SH-004 (repeat for more)")
    p.add_argument("--key", action="store_true", help="bind it to the agent's own key (verfy agent create NAME): only calls signed with that key are covered, whatever name they give")
    p.add_argument("--yes", action="store_true", help="give it without the question (a person still has to run this)")
    p.set_defaults(fn=cmd_grant)
    p = sub.add_parser("today", help="what your agents did today, in plain words, from the receipts")
    p.add_argument("--date", help="another day, YYYY-MM-DD")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_today)
    p = sub.add_parser("rule", help='rules in plain English: verfy rule add "ask before payments over 50"')
    p.add_argument("action", choices=["add", "explain", "list", "remove"])
    p.add_argument("text", nargs="*", help="the rule as a sentence (add, explain) or its id (remove); quotes are optional")
    p.add_argument("--yes", action="store_true", help="write without asking")
    p.set_defaults(fn=cmd_rule)
    p = sub.add_parser("timestamp", help="have a time stamp authority (RFC 3161) sign the ledger head")
    p.add_argument("action", nargs="?", choices=["stamp", "verify", "list"], default="stamp")
    p.add_argument("file", nargs="?")
    p.add_argument("--tsa", default=DEFAULT_TSA)
    p.add_argument("--ca", help="the authority's CA certificates, to check its signature with OpenSSL")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_timestamp)
    p = sub.add_parser("disclose", help="show chosen arguments of a receipt and keep the rest hidden")
    p.add_argument("action", nargs="?", choices=["make", "verify"], default="make")
    p.add_argument("file", nargs="?", help="verify: the disclosure file")
    p.add_argument("--seq", type=int)
    p.add_argument("--args", help="a JSON file with the arguments the agent used")
    p.add_argument("--show", default="", help="argument names to show, comma-separated")
    p.add_argument("--pub")
    p.add_argument("--out")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_disclose)
    p = sub.add_parser("evidence", help="a zip for an auditor: receipts mapped to SOC 2, ISO/IEC 42001, AIUC-1 and EU AI Act controls")
    p.add_argument("--framework", default="all", help="all, or a comma list of soc2, iso42001, aiuc1, eu-ai-act, nist-ai-rmf, owasp-asi")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--out")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_evidence)
    p = sub.add_parser("export", help="the ledger as OCSF events, OTLP logs, Splunk HEC events or a signed webhook (SIEM, SOAR), or as IETF-draft receipts (acta, aar)")
    p.add_argument("action", nargs="?", choices=["write", "verify"], default="write")
    p.add_argument("file", nargs="?")
    p.add_argument("--format", choices=["ocsf", "otel", "splunk", "datadog", "elastic", "sentinel", "webhook", "acta", "aar"], required=True)
    p.add_argument("--to", help="otel: an OTLP/HTTP logs endpoint; splunk: the HEC base URL; datadog: the logs intake of your site "
                   "(https://http-intake.logs.datadoghq.com); elastic: the index URL; sentinel: the data collection rule's stream URL; "
                   "webhook: the URL that takes the signed POST")
    p.add_argument("--key-from", metavar="VARIABLE", help="the environment variable with the token, key or secret (default VERFY_SPLUNK_TOKEN, "
                   "VERFY_DATADOG_API_KEY, VERFY_ELASTIC_API_KEY, VERFY_SENTINEL_SECRET or VERFY_WEBHOOK_SECRET); never read from the command line")
    p.add_argument("--all", action="store_true", help="splunk/webhook: send every receipt, not only those after the last run")
    p.add_argument("--pub")
    p.add_argument("--out")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_export)
    p = sub.add_parser("dispute", help="a signed dispute record from a receipt, with a first finding by fixed rules; send puts it in Verfy Cloud")
    p.add_argument("action", choices=["open", "verify", "send"])
    p.add_argument("file", nargs="?")
    p.add_argument("--seq", type=int)
    p.add_argument("--claim")
    p.add_argument("--by")
    p.add_argument("--out")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_dispute)
    p = sub.add_parser("agent", help="each agent's key and its life: register, approve, suspend, resume, retire, transfer, list (--orphaned)")
    p.add_argument("action", choices=["create", "list", "revoke", "verify", "did", "token", "token-verify",
                                      "register", "approve", "suspend", "resume", "retire", "transfer"],
                   help="did: the agent's and owner's did:key; token: a short-lived JWT for the agent; token-verify: check one; "
                        "register..transfer: the agent registry (who answers for it, and whether it may act)")
    p.add_argument("name", nargs="?", help="the agent's name (verify: the cert.json file; token-verify: the token or a file with it)")
    p.add_argument("--days", type=int, default=365, help="create: how long the key is good for; register: when the registration expires")
    p.add_argument("--reason")
    p.add_argument("--owner", help="register, transfer: the person who answers for it; verify, token-verify: the owner's public key")
    p.add_argument("--orphaned", action="store_true", help="list: only agents nobody looks after (exit 1 when there are any)")
    p.add_argument("--idle-days", type=int, default=30, help="list: days without a receipt before an agent counts as idle")
    p.add_argument("--json", action="store_true")
    p.add_argument("--ledger", help="verify: the agent's ledger too")
    p.add_argument("--revocation", action="append")
    p.add_argument("--ttl", default="1h", help="token: how long it is good for (60 s to 1 day; default 1h)")
    p.add_argument("--scope", action="append", help="token: a scope word for the service that reads it (repeat for more)")
    p.add_argument("--aud", help="token: the service it is for; token-verify: the audience to require")
    p.set_defaults(fn=cmd_agent)

    p = sub.add_parser("k8s", help="Kubernetes: an agent pod's egress rules (NetworkPolicy and CiliumNetworkPolicy) from the policy")
    p.add_argument("action", choices=["egress"])
    p.add_argument("--agent", required=True, help="the agent's name, matched by the pod label verfy.dev/agent")
    p.add_argument("--namespace", default="default")
    p.add_argument("--policy", help="a policy file to read instead of the one in force")
    p.set_defaults(fn=cmd_k8s)

    p = sub.add_parser("adapter", help="check a framework adapter keeps Verfy's contract (the conformance kit)")
    p.add_argument("action", choices=["check"])
    p.add_argument("target", nargs="?", help="MODULE:FUNCTION, a function run(recorder, name, args, body) (default: the reference adapter)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_adapter)

    p = sub.add_parser("coverage", help="tool calls Claude Code, Codex CLI or Gemini CLI made on this computer that Verfy never saw (a hook that was off)")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--all", action="store_true", help="also list sessions where every call had a receipt")
    p.add_argument("--root", help="where the transcripts are (with one --agent; default each agent's own folder)")
    p.add_argument("--agent", choices=["all", "claude", "codex", "gemini"], default="all",
                   help="whose sessions to compare with the receipts (default all: Claude Code, Codex CLI, Gemini CLI)")
    p.add_argument("--matrix", action="store_true", help="what Verfy sees and stops, per agent, framework and runtime, and how")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_coverage)

    p = sub.add_parser("facts", help="the trust registry's signed facts about one MCP server, checked with Verfy's published key")
    p.add_argument("server", nargs="?", help="the server's id on verfy.dev/servers (for example airtable)")
    p.add_argument("--file", help="check a facts file saved before, instead of fetching")
    p.add_argument("--save", help="also write the facts and their signature to this file")
    p.add_argument("--site", default="https://verfy.dev")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_facts)
    # `verfy mandate` (check, and from 0.50.0 issue, list, verify, revoke) is registered by cli050

    p = sub.add_parser("acs", help="be a Guardian for the OWASP Agent Control Standard (ACS 0.1.0): frameworks with an ACS adapter ask Verfy before each tool call")
    p.add_argument("action", choices=["init", "serve", "try"], help="init: make the HMAC secret; serve: answer ACS requests; try: send one command to a running Guardian")
    p.add_argument("command", nargs="?", help="try: the shell command to ask about")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--url", default="http://127.0.0.1:8787/acs", help="try: the Guardian's address")
    p.add_argument("--tool", default="Bash", help="try: the tool name to send (default Bash)")
    p.add_argument("--ask-as", choices=["ask", "defer", "deny"], default="ask", help="serve: answer ask; defer (wait for a person, deny after 5 minutes) or deny for clients that cannot ask one")
    p.add_argument("--no-modify", dest="no_modify", action="store_true", help="serve: for clients that cannot apply MODIFY: deny instead (modify_unsupported)")
    p.add_argument("--file", dest="acs_file", help="the key store (default ~/.verfy/acs.json)")
    p.add_argument("--key-id", help="init: the key_id label (default verfy-YYYY-MM)")
    p.add_argument("--force", action="store_true", help="init: replace an existing secret")
    p.set_defaults(fn=cmd_acs)

    p = sub.add_parser("redteam", help="run a fixed set of attacks (OWASP Agentic Top 10) against the policy in force: each must be stopped")
    p.add_argument("--policy", help="the policy to test (default the one in force here)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_redteam)

    p = sub.add_parser("trace", help="the agents in one or more ledgers and who handed work to whom")
    p.add_argument("--ledger", action="append", default=[], help="a ledger to read (repeat; default this computer's and its agents')")
    p.add_argument("--format", choices=["text", "json", "dot"], default="text")
    p.set_defaults(fn=cmd_trace)

    p = sub.add_parser("timeline", help="one HTML page with every receipt in a window, in order, for an incident")
    p.add_argument("--ledger", help="the ledger (default this computer's)")
    p.add_argument("--since", help="ISO 8601 start")
    p.add_argument("--until", help="ISO 8601 end")
    p.add_argument("--session", help="only this session")
    p.add_argument("--agent", help="only this agent")
    p.add_argument("--out", default="verfy-timeline.html")
    p.set_defaults(fn=cmd_timeline)

    p = sub.add_parser("usage", help="tokens the agents here used (Claude Code transcripts) by day, project, model or session, next to what Verfy decided")
    p.add_argument("--by", choices=["day", "project", "model", "session"], default="day")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--price", action="append", default=[], metavar="MODEL=IN,OUT[,CW,CR]", help="your price per million tokens, for a cost estimate (repeat; * for any model)")
    p.add_argument("--transcripts", help="the transcripts folder (default ~/.claude/projects)")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_usage)

    p = sub.add_parser("ready", help="may this agent go to production? READY, CONDITIONAL, EXCEPTION or BLOCKED, from checks on this machine")
    p.add_argument("action", nargs="?", choices=["check", "except"], default="check")
    p.add_argument("check", nargs="?", help="except: the check to make an exception for")
    p.add_argument("--agent", help="the agent, by the name in its receipts")
    p.add_argument("--policy", help="the policy to judge (default the one in force here)")
    p.add_argument("--reason", help="except: why")
    p.add_argument("--days", type=int, default=7, help="except: how long it lasts (1 to 90)")
    p.add_argument("--strict", action="store_true", help="exit 1 unless the answer is READY")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_ready)

    p = sub.add_parser("models", help="the AI models the agents here used (Claude Code transcripts), against models.allow, and what changed")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--policy")
    p.add_argument("--transcripts", help="the transcripts folder (default ~/.claude/projects)")
    p.add_argument("--no-save", action="store_true", help="do not remember what was seen")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_models)

    p = sub.add_parser("slo", help="how reliably the agents work, from their receipts: success, time per call, blocked; against your targets")
    p.add_argument("--by", choices=["agent", "tool"], default="agent")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--success", type=float, help="target share of calls that succeed, as 0.95")
    p.add_argument("--p95-ms", type=int, help="target 95th percentile of a call's time, in milliseconds")
    p.add_argument("--max-blocked", type=float, help="target ceiling of the share Verfy blocks, as 0.05")
    p.add_argument("--min", type=int, default=20, help="calls a group needs before it is judged")
    p.add_argument("--ledger")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_slo)

    p = sub.add_parser("bench", help="how fast Verfy decides here, and how it treats everyday commands and attacks; `bench security` runs the Verfy Agent Security Benchmark")
    p.add_argument("what", nargs="?", choices=["security", "mutate", "dlp", "trust", "speed", "surfaces", "corpus"],
                   help="corpus FILE: anyone's attacks and harmless calls in the open verfy-corpus/1 format (docs/BYPASS_CORPUS.md); surfaces: page code that steals cookies or tokens, text typed on the screen, keys handed to remote MCP servers, decoded code piped into an interpreter, and harmless inputs of the same shapes; speed: P50/P95/P99 of a decision in-process, in a Recorder and as a hook process; trust: forged, replayed or redirected agent messages, widened hand-overs, payments outside a mandate, changed or withdrawn passports; dlp: secrets hidden the ways attackers hide them, sent out four ways; security: the open benchmark of attacks and everyday actions by OWASP Agentic Top 10 category; mutate: the stopped attacks rewritten the ways attackers rewrite commands, and which get through")
    p.add_argument("file", nargs="?", help="with corpus: the corpus file (JSON lines)")
    p.add_argument("--export", metavar="FILE", help="with corpus: write Verfy's own surface red team in verfy-corpus/1, to run against any tool")
    p.add_argument("--sign", metavar="OUT", help="with corpus: also write the result signed with this computer's key, to publish with the corpus (0.64.0)")
    p.add_argument("--check-result", dest="check_result", metavar="RESULT", help="with corpus: check a signed result (and, given the corpus file, that it is that file's)")
    p.add_argument("--category", help="with security: only this category, such as ASI01")
    p.add_argument("--missed", action="store_true", help="with security: list each attack that got through and each false alarm")
    p.add_argument("--no-hook", dest="no_hook", action="store_true", help="with speed: skip timing the hook as its own process")
    p.add_argument("--policy")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--hook", action="store_true", help="also time the whole hook as agents run it (a new process per call)")
    p.add_argument("--samples", type=int, default=15)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_bench)

    p = sub.add_parser("outcome", help="check with the system itself that what an agent says happened did (HTTP, git, GitHub PR; a refund at Payme or Click), recorded as a receipt")
    p.add_argument("check", choices=["http", "git", "github-pr", "payme", "click"])
    p.add_argument("target", nargs="?", default="", help="http: the URL; github-pr: OWNER/REPO#N")
    p.add_argument("--status", type=int, default=200, help="http: the status it must answer (default 200)")
    p.add_argument("--contains", help="http: text the body must contain")
    p.add_argument("--json-path", help="http: a field in a JSON body, as a.b.0.c")
    p.add_argument("--equals", help="http: the value that field must have")
    p.add_argument("--auth-env", metavar="NAME", help="http: send the key in this environment variable, over https and to this host only (0.84.0); payme: PAYME_AUTH holds CASH-REGISTER-ID:KEY; click: CLICK_AUTH holds MERCHANT-USER-ID:SECRET-KEY")
    p.add_argument("--auth-header", metavar="HEADER", default="Authorization", help="http: the header the key goes in (default Authorization: Bearer)")
    p.add_argument("--repo", default=".", help="git: the clone to ask from (default this folder)")
    p.add_argument("--remote", default="origin")
    p.add_argument("--branch", default="main")
    p.add_argument("--commit", help="git: the commit that must be on the branch")
    p.add_argument("--merged", action="store_true", help="github-pr: it must be merged")
    p.add_argument("--receipt", metavar="ID", help="payme: the receipt whose money was to go back (0.84.0)")
    p.add_argument("--amount", metavar="SOM", help="payme: how much, in so'm")
    p.add_argument("--test", action="store_true", help="payme: ask the test cash register (checkout.test.paycom.uz)")
    p.add_argument("--payment-id", metavar="ID", help="click: the payment (0.84.0)")
    p.add_argument("--service-id", metavar="ID", help="click: your service")
    p.add_argument("--returned-status", type=int, metavar="CODE", help="click: the payment_status that means the money went back, from your Click documents; without it a person decides")
    p.add_argument("--of", help="the receipt id of the call this checks (rcpt_...)")
    p.add_argument("--no-record", action="store_true", help="do not write a receipt")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_outcome)

    p = sub.add_parser("preview", help="how much a delete would touch before anyone approves it: files for rm, rows for SQL (SQLite), with its hash")
    p.add_argument("kind", choices=["rm", "sql"])
    p.add_argument("operation", help="the shell command or the SQL statement")
    p.add_argument("--db", help="sql: the SQLite database, opened read-only")
    p.add_argument("--cwd", help="rm: the folder the command would run in (default this one)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_preview)

    p = sub.add_parser("memory", help="what agents remember and are told (instruction files, skills, their own notes), checked for hidden instructions")
    p.add_argument("action", choices=["scan"])
    p.add_argument("--root", default=".", help="the repository to include (default this folder)")
    p.add_argument("--all", action="store_true", help="also list low findings, such as links")
    p.add_argument("--strict", action="store_true", help="exit 1 when anything critical or high is found (for CI)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_memory)

    p = sub.add_parser("advisories", help="which MCP servers configured here a Verfy Advisory covers (OSV), by the version they run")
    p.add_argument("--config", action="append", default=[], help="an MCP config to read as well (repeat)")
    p.add_argument("--feed", default="https://verfy.dev/advisories/all.json")
    p.add_argument("--offline", action="store_true", help="do not ask the registries which version an unpinned package runs")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_advisories)

    p = sub.add_parser("mission", help="what one task may do, for a set time, on top of the policy (start, status, end, verify)")
    p.add_argument("action", choices=["start", "status", "end", "verify"])
    p.add_argument("file", nargs="?", help="start: a JSON file with the scope (tools, kinds, hosts); verify: a mission file")
    p.add_argument("--purpose", help="start: the task, in a few words (recorded)")
    p.add_argument("--hours", type=float, default=2.0, help="start: how long it lasts (at most 24; default 2)")
    p.add_argument("--agent", default="*", help="start: the agent it covers, by name or * pattern (default every agent)")
    for verdict in ("allow", "deny", "ask"):
        p.add_argument(f"--{verdict}-kind", action="append", default=[], metavar="KIND", help=f"start: kinds to {verdict} (shell, sql, payment, file_read, file_write, file_delete, network, message, other)")
        p.add_argument(f"--{verdict}-tool", action="append", default=[], metavar="TOOL", help=f"start: tool names or * patterns to {verdict}")
    p.add_argument("--host", action="append", default=[], help="start: the only hosts network calls may reach (repeat)")
    p.add_argument("--outside", choices=["ask", "deny"], default="ask", help="start: what happens to a call outside the allow lists (default ask)")
    p.add_argument("--on-expiry", choices=["normal", "stop"], default="normal", help="start: when it runs out, the policy alone again, or stop the agents")
    p.add_argument("--pub", help="verify: the public key it must be signed with")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_mission)

    p = sub.add_parser("claim", help="one signed file for an insurer or arbitrator: dispute, passkeys, attribution rule, verdict")
    p.add_argument("action", choices=["build", "verify", "rules"])
    p.add_argument("file", nargs="?", help="build: the dispute record; verify: the claim")
    p.add_argument("--verdict", help="build: the arbitrator's verdict file (verfy.verdict/1)")
    p.add_argument("--lock", help="build: verfy.lock, to see whether the tool changed under the agent")
    p.add_argument("--loss", action="append", default=[], metavar="FILE", help="build: a loss record about this payment (verfy.loss/1; repeat) (0.84.0)")
    p.add_argument("--coverage", metavar="FILE", help="build: the certificate the payment's receipt names (verfy.coverage/1)")
    p.add_argument("--guarantee", metavar="FILE", help="build: the guarantee the certificate was given under (verfy.guarantee/1)")
    p.add_argument("--out")
    p.add_argument("--ledger")
    p.set_defaults(fn=cmd_claim)
