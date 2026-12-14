"""Commands added in 0.63.0: ``verfy enforce windows`` and ``verfy attest``."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def _events(args) -> int:
    from . import wdac
    rows = wdac.events(args.limit)
    if rows is None:
        print("verfy enforce: cannot read the CodeIntegrity log here (Windows only; some systems need an administrator to read it)", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(rows, indent=2))
    elif not rows:
        print("No program was refused, or would have been, by an App Control policy.")
    else:
        for r in rows:
            print(f"{r['time']}  {'REFUSED' if r['refused'] else 'would refuse'}  {r['text'][:160]}")
    return 0


def cmd_enforce_windows(args) -> int:
    """0.63.0 wrote a policy; 0.64.0 keeps it through plan, deploy, status, promote and remove (appctl.py)."""
    from . import appctl, wdac
    action = "events" if args.events else (args.action or "plan")
    if action == "events":
        return _events(args)
    try:
        if action == "network-status":  # 0.65.0
            st = appctl.network_status()
            print(json.dumps(st, indent=2) if args.json else
                  ("Contained network: ready (an AppContainer connects only through Verfy's proxy)" if st["ready"] else f"Contained network: not ready: {st['why']}"))
            return 0 if st["ready"] else 1
        if action == "network-script":  # 0.67.0: for Intune, Group Policy or any tool that runs a script as SYSTEM
            print(appctl.network_script())
            return 0
        if action == "network-setup":
            st = appctl.network_setup(yes=args.yes)
            print(f"Contained network set up for {st['net_sid'][:24]}...: `verfy run --appcontainer --proxy` (and --isolate) now connect only "
                  "through Verfy's proxy; Windows' firewall refuses the rest. Undo: verfy enforce windows network-remove --yes")
            return 0
        if action == "network-remove":
            appctl.network_remove(yes=args.yes)
            print("Contained network removed: the loopback exemption and the firewall rule are gone.")
            return 0
        if action == "status":
            st = appctl.status()
            print(json.dumps(st, indent=2) if args.json else f"App Control: {st['summary']}")
            return 0
        if action == "deploy":
            st = appctl.deploy(yes=args.yes, skip_audit=args.skip_audit)
            print(f"App Control policy {st['policy_id']} version {st['version']} is in force ({st['mode']}).")
            print("  what it refuses or would refuse:  verfy enforce windows events")
            print("  take it out again:                verfy enforce windows remove --yes")
            return 0
        if action == "remove":
            st = appctl.remove(yes=args.yes)
            print(f"App Control policy {st['policy_id']} taken out. Windows applies that at once (some systems at the next restart).")
            return 0
        if action == "promote":
            res = appctl.promote(Path(args.out))
            print(f"The refusing version {res['version']} of policy {res['policy_id']} is written ({res['audit_events']} audit event(s) so far: "
                  "check `verfy enforce windows events` for programs you need first).")
            print("  put it in force (administrator):  verfy enforce windows deploy --yes")
            return 0 if res.get("compile_error") is None else 1
    except appctl.AppControlError as e:
        print(f"verfy enforce windows {action}: {e}", file=sys.stderr)
        return 3
    deny = ([] if args.no_defaults else list(wdac.DEFAULT_DENY)) + list(args.deny)
    if not deny and not args.deny_path:
        raise SystemExit("verfy enforce windows: nothing to deny (give --deny PROGRAM or --deny-path PATH, or leave the defaults on)")
    res = appctl.plan(Path(args.out), deny, args.deny_path, enforce=args.enforce, compile_it=sys.platform == "win32" and not args.xml_only)
    mode = "refuses them" if args.enforce else "audit mode: Windows starts them and logs each one it would refuse (event 3076)"
    print(f"App Control policy {res['policy_id']} version {res['version']}: allows everything else, denies {len(deny)} program(s)"
          + (f" and programs in {len(args.deny_path)} folder(s)" if args.deny_path else "") + f"; {mode}.")
    print(f"  policy:  {res['xml']}")
    if sys.platform == "win32" and not args.xml_only:
        print(f"  binary:  {res['cip']}" if res["compile_error"] is None else f"  binary:  not made ({res['compile_error']}); make it with ConvertFrom-CIPolicy")
    print("Verfy does not deploy it by itself. Next, from an administrator's terminal:")
    print("  verfy enforce windows deploy --yes      (CiTool --update-policy)")
    print("  verfy enforce windows status            (is it in force, and how)")
    if not args.enforce:
        print("  verfy enforce windows promote           (after audit mode: the refusing version, then deploy again)")
    return 0 if res["compile_error"] is None or not (sys.platform == "win32" and not args.xml_only) else 1


def cmd_enforce_status(args) -> int:
    from . import enforcement
    from .cli import get_policy
    res = enforcement.status(get_policy(args))
    print(json.dumps(res, indent=2) if args.json else enforcement.report(res))
    return 0


def cmd_enforce_report(args) -> int:
    """0.65.0: every surface (shell, files, network, browser, MCP, subprocesses, dynamic code) by the way it reached Verfy."""
    from . import enforcement
    from .cli import home_file
    from .receipts import read_ledger
    res = enforcement.ledger_report(read_ledger(args.ledger or home_file("ledger.jsonl")))
    print(json.dumps(res, indent=2) if args.json else enforcement.ledger_text(res))
    return 0


def cmd_completeness(args) -> int:
    """0.65.0: every tool call matched to its receipt, and the ledger checked against the heads recorded before."""
    from . import completeness
    from .cli import get_key, home_file, verfy_home
    from .receipts import public_from, read_ledger
    key = get_key(args.key, create=False)
    receipts = read_ledger(args.ledger or home_file("ledger.jsonl"))
    calls = completeness.transcript_calls(Path(args.transcripts) if args.transcripts else None, days=args.days)
    calls += completeness.codex_calls(days=args.days) + completeness.gemini_calls(days=args.days)  # 0.67.0
    res = completeness.run(receipts, key, verfy_home(), calls, public_from(args.public) if args.public else None)
    if args.sign:
        Path(args.sign).write_text(json.dumps(completeness.sign(res, key), indent=2) + "\n", "utf-8")
        print(f"wrote the signed result to {args.sign}", file=sys.stderr)
    print(json.dumps(res, indent=2) if args.json else completeness.report(res))
    return 0 if res["ok"] else 1


def cmd_enforce_parity(args) -> int:
    from . import enforcement
    print(json.dumps(enforcement.PARITY, indent=2) if args.json else enforcement.parity_report())
    return 0


def cmd_attest_server(args) -> int:
    from . import serverattest
    from .cli import get_key
    cmd = list(args.cmd or [])
    if cmd[:1] == ["--"]:
        cmd = cmd[1:]
    if not cmd and not args.url:
        raise SystemExit("verfy attest server: put the server command after `--`, or give --url")
    ident = serverattest.identity(cmd or None, url=args.url)
    key = get_key(args.key, create=True)
    doc = serverattest.statement(args.name, ident, key, sandbox=args.sandbox)
    if args.pin:
        p = serverattest.pin(Path.cwd(), args.name, ident)
        print(f"pinned {args.name} ({ident['digest']}) in {p}", file=sys.stderr)
    for u in ident["unpinned"]:
        print(f"verfy attest: not pinned: {u}", file=sys.stderr)
    text = json.dumps(doc, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", "utf-8")
        print(f"wrote the signed statement to {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_attest_verify(args) -> int:
    from . import serverattest
    from .receipts import public_from
    try:
        doc = json.loads(Path(args.file).read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise SystemExit(f"verfy attest verify: {e}")
    res = serverattest.verify(doc, public_from(args.key) if args.key else None)
    if args.json:
        print(json.dumps(res))
    else:
        print(("valid: " if res["ok"] else "NOT valid: ") + res["why"])
        if res["ok"]:
            ident = doc.get("identity") or {}
            print(f"  server {doc.get('server')}, sandbox {doc.get('sandbox')}, at {doc.get('at')}, digest {ident.get('digest')}")
            for u in ident.get("unpinned") or []:
                print(f"  not pinned: {u}")
    return 0 if res["ok"] else 1


def proxy_attest(name: str, cmd: list[str] | None, url: str | None, key, sandbox: str, home: Path) -> str | None:
    """``verfy proxy --attest``: refuse a server that is not what was pinned; write its signed statement. The reason
    it was refused, or None."""
    from . import serverattest
    ident = serverattest.identity(cmd, url=url)
    try:
        why = serverattest.check_pin(Path.cwd(), name, ident)
    except (OSError, ValueError) as e:
        return f"cannot read {serverattest.PIN_FILE}: {e}"
    if why:
        return why + f". Check the update, then pin it again: verfy attest server {name} --pin -- ..."
    doc = serverattest.statement(name, ident, key, sandbox=sandbox)
    d = home / "attestations"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{serverattest_safe(name)}.json").write_text(json.dumps(doc, indent=2) + "\n", "utf-8")
    for u in ident["unpinned"]:
        print(f"verfy proxy: {name}: not pinned: {u}", file=sys.stderr)
    if url and serverattest.load_pins(Path.cwd())["servers"].get(name):
        recheck(name, url, Path.cwd())
    return None


RECHECK_SECONDS = 600


def recheck(name: str, url: str, folder: Path, every: float = RECHECK_SECONDS, stop=None) -> None:
    """0.64.0: a pinned remote server is checked again while the gateway runs: when its key stops matching, the gateway
    stops, so a server swapped out in the middle of a session is not used further."""
    import os
    import threading
    from . import serverattest

    waiter = stop or threading.Event()

    def loop() -> None:
        while not waiter.wait(every):
            try:
                ident = serverattest.identity(None, url=url)
                if (ident["parts"].get("tls") or {}).get("sha256") is None:
                    continue  # unreachable now: the next request fails on its own
                why = serverattest.check_pin(folder, name, ident)
            except (OSError, ValueError):
                continue
            if why:
                print(f"verfy proxy: stopped {name}: {why}", file=sys.stderr)
                os._exit(3)  # noqa: SLF001 - the whole gateway stops, whatever thread is serving

    threading.Thread(target=loop, name=f"verfy-recheck-{name}", daemon=True).start()


def serverattest_safe(name: str) -> str:
    import re
    return re.sub(r"[^\w.-]", "_", name)[:80] or "server"


def register(sub) -> None:
    p = sub.add_parser("enforce", help="have the operating system refuse programs before they start (Windows: an App Control policy)")
    es = p.add_subparsers(dest="enforce_cmd", metavar="system", required=True)
    x = es.add_parser("status", help="every layer of Verfy on this computer (hooks, gateway, sandbox, App Control) and whether it is on")
    x.add_argument("--policy")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_enforce_status)
    x = es.add_parser("report", help="every surface (shell, files, network, browser, MCP, subprocesses, dynamic code) by the way it reached Verfy, from the receipts")
    x.add_argument("--ledger")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_enforce_report)
    x = es.add_parser("parity", help="what `verfy run --isolate` holds on Linux, macOS and Windows, side by side")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_enforce_parity)
    x = es.add_parser("windows", help="an App Control for Business (WDAC) policy that refuses programs agents misuse: plan, deploy, status, promote, remove")
    x.add_argument("action", nargs="?", choices=["plan", "deploy", "status", "promote", "remove", "events", "network-setup", "network-remove", "network-status", "network-script"],
                   help="plan (default): write it in audit mode; deploy: put it in force (administrator, --yes); status; "
                        "promote: the refusing version after audit mode; remove (administrator, --yes); events: what it refused; "
                        "network-setup / network-remove (administrator, --yes): let an AppContainer connect only through Verfy's proxy; network-status")
    x.add_argument("--yes", action="store_true", help="with deploy or remove: do it")
    x.add_argument("--skip-audit", dest="skip_audit", action="store_true", help="with deploy: allow a refusing policy that never ran in audit mode here")
    x.add_argument("--deny", action="append", default=[], metavar="PROGRAM", help="a program to refuse, by its file name (repeat)")
    x.add_argument("--deny-path", dest="deny_path", action="append", default=[], metavar="PATH",
                   help="a folder no program may start from, such as %%OSDRIVE%%\\Users\\*\\AppData\\Local\\Temp\\* (repeat)")
    x.add_argument("--no-defaults", dest="no_defaults", action="store_true", help="leave out the default list (mshta, wscript, cscript, wmic, ...)")
    x.add_argument("--enforce", action="store_true", help="refuse them; by default the policy is in audit mode and only logs")
    x.add_argument("--out", default="verfy-app-control", help="the folder to write to (default ./verfy-app-control)")
    x.add_argument("--xml-only", dest="xml_only", action="store_true", help="write only the XML, not the binary policy")
    x.add_argument("--events", action="store_true", help="the same as the events action (0.63.0)")
    x.add_argument("--limit", type=int, default=50)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_enforce_windows)

    p = sub.add_parser("taint", help="text from outside (pages, searches, MCP servers) Verfy follows, and the actions it flowed into (VFY-FLOW-002)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_taint)

    p = sub.add_parser("undo", help="put back files an agent changed or deleted, from Verfy's file journal")
    p.add_argument("session", nargs="?", help="the journal id from `verfy undo --list`, a session id, or latest")
    p.add_argument("--list", action="store_true", help="the sessions with changes to put back")
    p.add_argument("--last", type=int, help="only the newest N changes")
    p.add_argument("--remove-new", dest="remove_new", action="store_true", help="also remove files the agent created")
    p.add_argument("--yes", action="store_true", help="do it; without it, only show what would be done")
    p.set_defaults(fn=cmd_undo)

    p = sub.add_parser("completeness", help="every tool call an agent made matched to its receipt, and the ledger checked against what it said before")
    p.add_argument("--days", type=int, default=7, help="transcripts changed in the last N days (default 7)")
    p.add_argument("--transcripts", help="the folder of Claude Code transcripts (default ~/.claude/projects)")
    p.add_argument("--ledger")
    p.add_argument("--key")
    p.add_argument("--public", help="the public key the ledger is signed with, when it is not this computer's key (after a rotation)")
    p.add_argument("--sign", metavar="OUT", help="also write the result signed with this computer's key")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_completeness)

    p = sub.add_parser("attest", help="sign what an MCP server is (its program, package, image or certificate), pin it, and check a statement")
    at = p.add_subparsers(dest="attest_cmd", metavar="action", required=True)
    x = at.add_parser("server", help="hash what a server runs and sign it; --pin makes `verfy proxy --attest` refuse it when it changes")
    x.add_argument("name")
    x.add_argument("--url", help="a remote server: its URL (the certificate's SHA-256 is recorded)")
    x.add_argument("--pin", action="store_true", help=f"write its digest to ./verfy.attest.json")
    x.add_argument("--sandbox", choices=["none", "watch", "contain"], default="none", help="the sandbox it runs in, as the statement says")
    x.add_argument("--key")
    x.add_argument("--out", help="write the signed statement here instead of printing it")
    x.add_argument("cmd", nargs="*", help="-- the server command")
    x.set_defaults(fn=cmd_attest_server)
    x = at.add_parser("verify", help="check a signed server statement")
    x.add_argument("file")
    x.add_argument("--key", help="the public key (or key file) it must be signed by")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_attest_verify)


def cmd_taint(args) -> int:
    """0.68.0: text from outside (pages, searches, MCP servers) kept for VFY-FLOW-002, and where it flowed."""
    from . import lineage
    from .cli import verfy_home
    res = lineage.provenance(verfy_home())
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"Text from outside kept now: {len(res['sources'])} source(s); flows into actions: {len(res['flows'])}")
    for s in res["sources"][-30:]:
        print(f"  SOURCE  session {s['session'][:12]}  {s['source']}  ({s['prints']} fingerprints)")
    for f in res["flows"][-30:]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(f.get("at", 0)))
        print(f"  FLOW    {when}  {f.get('verdict')}  into a {f.get('kind') or 'call'}  from {f.get('source')}")
    return 0


def cmd_undo(args) -> int:
    """0.68.0: put back files an agent changed or deleted (journal.py)."""
    from . import journal
    from .cli import verfy_home
    home = verfy_home()
    journal.prune(home)
    sessions = journal.sessions(home)
    if args.list or not args.session:
        if not sessions:
            print("The journal is empty: no agent call changed a file since it was turned on (or the last 7 days).")
            return 0
        print("Sessions with changes Verfy can put back (newest first):")
        for s in sessions[:20]:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(s["last"]))
            print(f"  {s['id']}  {when}  {s['changes']:>4} change(s)  session {s['session'][:36]}")
        print("Put one back: verfy undo ID (shows what it would do), then verfy undo ID --yes")
        return 0
    sid = sessions[0]["id"] if args.session == "latest" and sessions else args.session
    match = [s for s in sessions if s["id"].startswith(sid) or s["session"] == sid]
    if not match:
        print(f"verfy undo: no journaled session {args.session}", file=sys.stderr)
        return 1
    plan = journal.undo(home, match[0]["id"], last=args.last, remove_new=args.remove_new, dry_run=not args.yes)
    verb = "Done" if args.yes else "Would do (add --yes to do it)"
    print(f"{verb}, session {match[0]['id']}:")
    for p in plan:
        print(f"  {p['action']:<26} {p['path']}" + (f"  ({p['why']})" if p["why"] else ""))
        if p["action"] == "restore snapshot":
            for rel in p["changed"][:20]:
                print(f"      {'put back':<9} {rel}")
            for rel in p["new"][:20]:
                print(f"      {'remove' if args.remove_new else 'keep':<9} {rel}")
            more = len(p["changed"]) + len(p["new"]) - min(len(p["changed"]), 20) - min(len(p["new"]), 20)
            if more > 0:
                print(f"      and {more} more")
    return 0
