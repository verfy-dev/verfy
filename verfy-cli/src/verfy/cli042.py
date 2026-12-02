"""Commands added in 0.42.0: ``verfy session`` (sessions that read instructions from outside), ``verfy injection scan``
(read a file or a page the way the hook reads a tool's result) and ``verfy egress`` (the network proxy on its own;
``verfy run --proxy`` starts one for a command)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def _cli():
    from . import cli
    return cli


def cmd_session(args) -> int:
    from . import sessions
    from .cli029 import _person
    home = _cli().verfy_home()
    if args.action == "list":
        rows = sessions.marked(home)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("No session on this computer read text written as instructions to the agent (in the last 7 days).")
            return 0
        print("Sessions that read text written as instructions to the agent; risky actions in them need a person:")
        for r in rows:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["at"])) if isinstance(r["at"], (int, float)) else "?"
            print(f"  {r['file'][:12]}  {when}  {r['tool']}: {r['what']}")
        print("A person clears one with `verfy session clear ID`, or all with `verfy session clear --all`.")
        return 0
    if not args.id and not args.all:
        raise SystemExit("verfy session clear: give the session (its id, or the start shown by `verfy session list`), or --all")
    if not _person("verfy session clear"):
        return 1
    n = sessions.clear(home, None if args.all else args.id)
    print(f"Cleared {n} session{'s' if n != 1 else ''}." if n else "No such session was marked.")
    return 0 if n or args.all else 1


def cmd_injection(args) -> int:
    from . import injection
    if args.file == "-":
        text = sys.stdin.read()
    else:
        try:
            text = Path(args.file).read_text("utf-8", errors="replace")
        except OSError as e:
            raise SystemExit(f"verfy injection scan: {e}")
    found = injection.scan(text, outside=args.outside)
    if args.json:
        print(json.dumps({"file": args.file, "outside": args.outside, "findings": found}, indent=2))
    elif not found:
        print(f"{args.file}: nothing written as instructions to the agent was found" + (" (checks for outside text included)." if args.outside else "."))
    else:
        print(f"{args.file}: text written as instructions to the agent:")
        for f in found:
            print(f"  [{f['rule']}] {f['message']}")
    return 1 if found else 0


def cmd_proxy(args) -> int:
    from . import egress
    from .hookenv import _hook_record
    import functools
    pol = _cli().get_policy(args)
    record = functools.partial(_hook_record, policy=pol, agent="proxy")
    gate = egress.Gate(pol, record=None if args.no_receipts else record, agent="proxy", on_ask=args.on_ask)
    try:
        server = egress.serve(gate, args.port)
    except OSError as e:
        raise SystemExit(f"verfy egress: cannot listen on 127.0.0.1:{args.port} ({e})")
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"verfy egress: listening on {url}. Point programs at it:")
    print(f"  export HTTPS_PROXY={url} HTTP_PROXY={url} NO_PROXY=localhost,127.0.0.1")
    print(f"  (PowerShell: $env:HTTPS_PROXY='{url}'; $env:HTTP_PROXY='{url}')")
    print("Ctrl+C stops it and prints what went through.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        for line in gate.summary():
            print(line)
    return 0


def register(sub) -> None:
    p = sub.add_parser("session", help="the sessions that read text written as instructions to the agent (list, clear)")
    p.add_argument("action", choices=["list", "clear"])
    p.add_argument("id", nargs="?", help="clear: the session id, or the start shown by `verfy session list`")
    p.add_argument("--all", action="store_true", help="clear: every session")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_session)

    p = sub.add_parser("injection", help="read a file or page as the hook reads a tool's result: is there text written as instructions to the agent?")
    p.add_argument("action", choices=["scan"])
    p.add_argument("file", help="the file, or - for standard input")
    p.add_argument("--outside", action="store_true", help="also the checks for text from outside (the network, MCP servers)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_injection)

    p = sub.add_parser("egress", help="run Verfy's network proxy on 127.0.0.1: each connection through it is checked against the policy (verfy run --proxy starts one for a command)")
    p.add_argument("--port", type=int, default=8899, help="the port (default 8899; 0 for any free one)")
    p.add_argument("--on-ask", choices=["deny", "allow"], default="deny", help="a host the policy would ask about is refused (default) or let through and recorded")
    p.add_argument("--no-receipts", action="store_true", help="do not record connections in the ledger")
    p.add_argument("--policy")
    p.set_defaults(fn=cmd_proxy)
