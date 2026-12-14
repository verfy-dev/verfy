"""Commands added in 0.63.0: ``verfy enforce windows`` and ``verfy attest``."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def cmd_enforce_windows(args) -> int:
    from . import wdac
    if args.events:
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
    deny = ([] if args.no_defaults else list(wdac.DEFAULT_DENY)) + list(args.deny)
    if not deny and not args.deny_path:
        raise SystemExit("verfy enforce windows: nothing to deny (give --deny PROGRAM or --deny-path PATH, or leave the defaults on)")
    xml, pid = wdac.policy(deny, args.deny_path, audit=not args.enforce)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    xml_path = out / "verfy-app-control.xml"
    xml_path.write_text(xml, "utf-8")
    cip = out / f"{pid}.cip"
    made = None
    if sys.platform == "win32" and not args.xml_only:
        made = wdac.compile_policy(xml_path, cip)
    mode = "refuses them" if args.enforce else "audit mode: Windows starts them and logs each one it would refuse (event 3076)"
    print(f"App Control policy {pid}: allows everything else, denies {len(deny)} program(s)"
          + (f" and programs in {len(args.deny_path)} folder(s)" if args.deny_path else "") + f"; {mode}.")
    print(f"  policy:  {xml_path}")
    if sys.platform == "win32" and not args.xml_only:
        print(f"  binary:  {cip}" if made is None else f"  binary:  not made ({made}); make it with ConvertFrom-CIPolicy")
    print("Verfy does not deploy it. As an administrator:")
    print(f"  deploy:      CiTool --update-policy \"{cip}\"")
    print(f"  take it out: CiTool --remove-policy \"{pid}\"")
    print("  what it refused or would refuse:  verfy enforce windows --events")
    if not args.enforce:
        print("When the events show nothing you need, write it again with --enforce and deploy that one.")
    return 0 if made is None else 1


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
    return None


def serverattest_safe(name: str) -> str:
    import re
    return re.sub(r"[^\w.-]", "_", name)[:80] or "server"


def register(sub) -> None:
    p = sub.add_parser("enforce", help="have the operating system refuse programs before they start (Windows: an App Control policy)")
    es = p.add_subparsers(dest="enforce_cmd", metavar="system", required=True)
    x = es.add_parser("windows", help="write an App Control for Business (WDAC) policy that denies programs agents misuse; you deploy it")
    x.add_argument("--deny", action="append", default=[], metavar="PROGRAM", help="a program to refuse, by its file name (repeat)")
    x.add_argument("--deny-path", dest="deny_path", action="append", default=[], metavar="PATH",
                   help="a folder no program may start from, such as %%OSDRIVE%%\\Users\\*\\AppData\\Local\\Temp\\* (repeat)")
    x.add_argument("--no-defaults", dest="no_defaults", action="store_true", help="leave out the default list (mshta, wscript, cscript, wmic, ...)")
    x.add_argument("--enforce", action="store_true", help="refuse them; by default the policy is in audit mode and only logs")
    x.add_argument("--out", default="verfy-app-control", help="the folder to write to (default ./verfy-app-control)")
    x.add_argument("--xml-only", dest="xml_only", action="store_true", help="write only the XML, not the binary policy")
    x.add_argument("--events", action="store_true", help="list what an App Control policy refused, or would have, on this computer")
    x.add_argument("--limit", type=int, default=50)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_enforce_windows)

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
