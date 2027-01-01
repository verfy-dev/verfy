"""Commands added in 0.63.0: ``verfy enforce windows`` and ``verfy attest``."""

from __future__ import annotations

import json
import os
import shutil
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
    p.add_argument("--graph", choices=("dot", "mermaid", "json"),
                   help="0.70.0: the provenance graph, each source joined to the actions its text flowed into (dot for Graphviz)")
    p.set_defaults(fn=cmd_taint)

    p = sub.add_parser("hwkey", help="0.70.0: sign the ledger's head with a key held in hardware (TPM 2.0, or a YubiKey, smart card or HSM "
                                     "through PKCS #11), optionally written to Sigstore's public transparency log")
    hw = p.add_subparsers(dest="action", required=True)
    x = hw.add_parser("init", help="make a P-256 signing key in the hardware (or use one there with --existing)")
    g = x.add_mutually_exclusive_group(required=True)
    g.add_argument("--tpm", action="store_true", help="this computer's TPM 2.0, through tpm2-tools")
    g.add_argument("--pkcs11", metavar="MODULE", help="a PKCS #11 module: libykcs11 for a YubiKey, opensc-pkcs11, an HSM's library")
    x.add_argument("--id", default="5646", help="PKCS #11: the key's id in hex (a YubiKey's PIV slot 9c is 02)")
    x.add_argument("--label", default="verfy", help="PKCS #11: the key's label")
    x.add_argument("--token", help="PKCS #11: the token's label, when more than one is plugged in")
    x.add_argument("--existing", action="store_true", help="PKCS #11: use the key already at --id instead of making one")
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("test", help="0.71.0: check that a TPM or a YubiKey works with Verfy, without touching the key Verfy uses; "
                                    "a report to keep or share")
    g = x.add_mutually_exclusive_group(required=True)
    g.add_argument("--tpm", action="store_true")
    g.add_argument("--pkcs11", metavar="MODULE")
    x.add_argument("--id", help="PKCS #11: the id of a P-256 key already on the token (the test never makes one)")
    x.add_argument("--token")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("attest", help="0.72.0: show someone else the TPM key is in a real TPM: the EK certificate, a new AK and "
                                      "the TPM's signed statement about the key, in one file for the verifier")
    x.add_argument("-o", "--out", required=True)
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("attest-check", help="the verifier's side: check an attestation and write a challenge; with --answer, "
                                            "check the computer's answer")
    x.add_argument("bundle")
    x.add_argument("--ca", help="the TPM maker's CA certificates (PEM) to trust")
    x.add_argument("--challenge", help="where to write the challenge for the computer (the secret is kept next to it, .secret)")
    x.add_argument("--answer", help="the computer's answer (verfy hwkey attest-answer)")
    x.add_argument("--secret", help="the .secret file written with the challenge")
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("attest-answer", help="the computer's side: the TPM opens the verifier's challenge")
    x.add_argument("challenge")
    x.add_argument("-o", "--out", required=True)
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("status", help="the hardware key Verfy uses, and the checkpoints signed with it")
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("sign", help="sign the ledger's head now (one signature covers every receipt up to it)")
    x.add_argument("--rekor", nargs="?", const="https://rekor.sigstore.dev", metavar="URL",
                   help="also write it to Sigstore's public transparency log (only the checkpoint's hash, signature and public key go there)")
    x.add_argument("--ledger")
    x.set_defaults(fn=cmd_hwkey)
    x = hw.add_parser("verify", help="check a checkpoint: no hardware needed")
    x.add_argument("file")
    x.add_argument("--ledger")
    x.add_argument("--pub", help="the hardware key's public key (key.pem) to require; default: the one pinned on this computer")
    x.add_argument("--online", action="store_true", help="also fetch its Rekor entry again, to show it is still in the log")
    x.set_defaults(fn=cmd_hwkey)

    p = sub.add_parser("inventory", help="0.70.0: every AI agent and MCP server on this computer, whether Verfy guards each, "
                                         "as text, JSON or a CycloneDX 1.6 BOM")
    p.add_argument("--json", action="store_true")
    p.add_argument("--cyclonedx", action="store_true", help="a CycloneDX 1.6 BOM: agents as applications, MCP servers as services")
    p.add_argument("--fail-unguarded", dest="fail_unguarded", action="store_true",
                   help="exit 1 when an agent found here runs without Verfy's hook")
    p.set_defaults(fn=cmd_inventory)

    p = sub.add_parser("oauth", help="0.72.0: sign in to a remote MCP server with OAuth, so the gateway can guard it "
                                     "(verfy proxy --url URL --oauth; verfy setup --write adds it)")
    oa = p.add_subparsers(dest="action", required=True)
    x = oa.add_parser("login", help="sign in in your browser and keep the token (encrypted for this user on Windows, 0600 elsewhere)")
    x.add_argument("url")
    x.add_argument("--client-id", dest="client_id", help="when the server does not register clients on the fly")
    x.add_argument("--scope")
    x.add_argument("--no-browser", dest="no_browser", action="store_true", help="only print the address to open")
    x.set_defaults(fn=cmd_oauth)
    x = oa.add_parser("status", help="the servers signed in to (never the tokens)")
    x.set_defaults(fn=cmd_oauth)
    x = oa.add_parser("logout", help="forget the token for a server")
    x.add_argument("url")
    x.set_defaults(fn=cmd_oauth)

    p = sub.add_parser("mdm", help="0.79.0: scripts that install Verfy on every computer of a fleet through Jamf, Kandji or Intune "
                                   "and set it up machine-wide (verfy setup --system --write)")
    p.add_argument("kind", choices=("jamf", "kandji", "intune"))
    p.add_argument("--out", default=".", help="the folder to write the scripts in (default: here)")
    p.add_argument("--protect", action="store_true", help="macOS and Linux: also run `verfy protect on --signer` on each computer")
    p.add_argument("--version", metavar="X.Y.Z", help="the release to install (default: this Verfy's version)")
    p.set_defaults(fn=cmd_mdm)

    p = sub.add_parser("migrate", help="0.77.0: move from another agent guard (dcg, CC Safety Net, Pipelock, Rampart, HOL Guard...) "
                                       "to Verfy: lists their hooks; --from NAME --write takes them out and adds Verfy's")
    p.add_argument("--from", dest="source", action="append", metavar="NAME", help="the guard to move from (as listed), or `all`")
    p.add_argument("--write", action="store_true", help="make the change (a backup of each file is kept)")
    p.add_argument("--no-daemon", dest="no_daemon", action="store_true", help="leave the hook daemon off")
    p.set_defaults(fn=cmd_migrate)

    p = sub.add_parser("hookd", help="0.72.0: keep the hook in memory so each tool call is answered without starting Verfy again")
    p.add_argument("action", choices=("enable", "disable", "status", "stop", "run", "native", "native-off"),
                   help="enable: start it and keep it started; disable: stop it and answer the hook as before; run: in the foreground; "
                        "native: ask it from verfy-hook, the client without Python that is in this package (setup does it too; native PATH: a file of "
                        "your own); native-off: remove that client and keep the Python one")
    p.add_argument("path", nargs="?", help="native: a verfy-hook file of your own to install")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_hookd)

    p = sub.add_parser("protect", help="0.73.0: lock Verfy's policy and key with the operating system, so a write that gets past "
                                       "the rules still fails (macOS: immutable flag; Windows: read-only and a deny rule; Linux: read-only); 0.74.0: "
                                       "with sudo, on Linux and macOS, a flag only an administrator can take off")
    p.add_argument("action", choices=("on", "off", "status"))
    p.add_argument("--json", action="store_true")
    p.add_argument("--signer", action="store_true", help="0.75.0, with sudo on Linux and macOS: move the signing key to Verfy's "
                   "signer, a service under the administrator's account, so your account (and an agent) can no longer read it")
    p.set_defaults(fn=cmd_protect)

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
    if getattr(args, "graph", None):
        print(lineage.graph(res, args.graph))
        return 0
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


def cmd_hwkey(args) -> int:
    """0.70.0: a signing key held in hardware, for ledger checkpoints (hwkey.py, rekor.py)."""
    from . import hwkey, rekor
    from .cli import _ledger_path, verfy_home
    from .receipts import read_ledger
    home = verfy_home()
    try:
        if args.action == "init":
            if args.tpm:
                key = hwkey.tpm_init(home)
            else:
                key = hwkey.pkcs11_init(home, args.pkcs11, args.id, args.label, args.token, args.existing)
            print(f"Hardware key ready ({key['kind']}): {key['thumbprint']}")
            print(f"Its public key: {Path(home, 'hwkey', 'key.pem')}  (give it to whoever checks your checkpoints)")
            print("Sign the ledger's head: verfy hwkey sign [--rekor]")
            return 0
        if args.action in ("attest", "attest-check", "attest-answer"):
            return _hwkey_attest(args, home)
        if args.action == "test":
            rep = hwkey.selftest("tpm" if args.tpm else "pkcs11", args.pkcs11, args.id, args.token)
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                print(f"Hardware      {rep['kind']}  {rep['device'] or '?'}  ({rep['system']}, verfy {rep['verfy']})")
                for st in rep["steps"]:
                    print(f"  {'ok  ' if st['ok'] else 'FAIL'}  {st['step']}" + (f"  ({st['detail']})" if st["detail"] else ""))
                print("Works with Verfy." if rep["ok"] else "Does NOT work with Verfy yet.",
                      "Share the report (--json) at https://github.com/verfy-dev/verfy/issues so this device is listed as tested.")
            return 0 if rep["ok"] else 1
        if args.action == "status":
            key = hwkey.load_key(home)
            if key is None:
                print("No hardware key: verfy hwkey init --tpm, or verfy hwkey init --pkcs11 MODULE")
                return 1
            print(f"Hardware key  {key['kind']}  {key['thumbprint']}  made {key.get('created')}")
            for f in hwkey.checkpoints(home)[-20:]:
                doc = json.loads(f.read_text("utf-8"))
                st = doc["statement"]
                where = f"  Rekor #{doc['rekor']['logIndex']}" if doc.get("rekor") else ""
                print(f"  #{st.get('seq')}  {st.get('signed_at')}  {st.get('head', '')[:16]}{where}")
            return 0
        if args.action == "sign":
            receipts = read_ledger(_ledger_path(args))
            doc = hwkey.checkpoint(home, receipts)
            path = Path(doc.pop("_path"))
            print(f"Signed receipt #{doc['statement']['seq']} ({doc['statement']['head'][:16]}...) with the {doc['statement']['key_kind']} key.")
            if args.rekor:
                entry = rekor.upload(doc, args.rekor)
                doc["rekor"] = entry
                path.write_text(json.dumps(doc, indent=2), "utf-8")
                print(f"Written to {entry['log']}: entry {entry['logIndex']} ({entry['uuid'][:20]}...), checked: signed entry timestamp, "
                      "inclusion proof and the log's signed checkpoint.")
            print(f"Saved {path}. Check it: verfy hwkey verify {path}")
            return 0
        doc = json.loads(Path(args.file).read_text("utf-8"))
        pinned = None
        if args.pub:
            pinned = hwkey.point_to_jwk(hwkey.pem_to_der(Path(args.pub).read_text("utf-8")))
        elif hwkey.load_key(home):
            pinned = hwkey.load_key(home)["jwk"]
        lp = _ledger_path(args)
        receipts = read_ledger(lp) if lp.exists() else None
        res = hwkey.check(doc, receipts, pinned)
        st = res.get("statement") or {}
        print(f"Checkpoint    receipt #{st.get('seq')}  {st.get('head')}")
        print(f"Signed        {st.get('signed_at')} with a {st.get('key_kind')} key {st.get('key')}")
        print(f"Signature     {'good' if res['signature'] else 'BAD'}")
        print(f"Key           {'the pinned one' if res['key'] and pinned else 'as named' if res['key'] else 'NOT the pinned one'}")
        if res["in_ledger"] is not None:
            print(f"Ledger        {'receipt #' + str(st.get('seq')) + ' and every receipt before it' if res['in_ledger'] else 'NOT this ledger'}")
        ok = res["ok"]
        if doc.get("rekor"):
            entry = rekor.fetch(doc["rekor"]) if args.online else doc["rekor"]
            rv = rekor.verify_entry(entry, doc)
            print(f"Rekor         {'entry ' + str(rv.get('log_index')) + ' in ' + entry['log'] + (', fetched again now' if args.online else '') if rv['ok'] else 'FAILED: ' + '; '.join(rv['problems'])}")
            ok = ok and rv["ok"]
        for p in res["problems"]:
            print(f"  problem: {p}")
        return 0 if ok else 1
    except (hwkey.HwKeyError, rekor.RekorError, OSError, ValueError, KeyError) as e:
        print(f"verfy hwkey: {e}", file=sys.stderr)
        return 1


def cmd_inventory(args) -> int:
    """0.70.0: the AI on this computer (inventory.py)."""
    from . import inventory
    inv = inventory.collect()
    bad = inventory.unguarded(inv)
    if args.cyclonedx:
        print(json.dumps(inventory.cyclonedx(inv), indent=2))
    elif args.json:
        print(json.dumps(inv, indent=2))
    else:
        guarded = sum(1 for a in inv["agents"] if a["guard"] == "on")
        print(f"Agents        {len(inv['agents'])} found, {guarded} guarded by Verfy")
        for a in inv["agents"]:
            mark = {"on": "guarded", "off": "NOT GUARDED", "unreadable": "hook file unreadable", "no hooks": "no hooks (MCP gateway only)"}[a["guard"]]
            print(f"  {a['name']:<16} {mark}" + (f"  ({a['hook_file']})" if a["hook_file"] else ""))
        behind = sum(1 for x in inv["servers"] if x.get("gateway"))
        print(f"MCP servers   {len(inv['servers'])}, {behind} behind Verfy's gateway")
        for x in inv["servers"]:
            how = x.get("url") or " ".join(v for v in (x.get("program"), x.get("package")) if v)
            print(f"  {x['name']:<16} {x['agent']} {x['scope']:<8} {'gateway' if x.get('gateway') else 'direct ':<8} {how}"
                  + (f"  [{', '.join(x['findings'])}]" if x["findings"] else ""))
        print(f"Receipts      {inv['receipts']}" + (f"; hardware key {inv['hardware_key']['kind']}" if inv["hardware_key"] else ""))
        if bad:
            print(f"Not guarded: {', '.join(bad)}. Fix: verfy setup --write")
    return 1 if args.fail_unguarded and bad else 0


def cmd_oauth(args) -> int:
    """0.72.0: OAuth sign-in for remote MCP servers (oauth.py)."""
    from . import oauth
    from .cli import verfy_home
    home = verfy_home()
    try:
        if args.action == "login":
            got = oauth.login(home, args.url, client_id=args.client_id, scope=args.scope,
                              open_browser=(lambda u: None) if args.no_browser else None)
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(got["expires_at"])) if got.get("expires_at") else "no end given"
            print(f"Signed in to {got['url']} through {got['issuer']} (token until {when}).")
            print(f"Put it behind the gateway: verfy setup --write, or verfy proxy --name NAME --url {got['url']} --oauth")
            return 0
        if args.action == "logout":
            print("Forgotten." if oauth.logout(home, args.url) else f"Not signed in to {args.url}.")
            return 0
        rows = oauth.signed_in(home)
        if not rows:
            print("Not signed in to any server. verfy oauth login URL")
        for r in rows:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["expires_at"])) if r.get("expires_at") else "-"
            print(f"  {r['url']}  via {r['issuer']}  until {when}  {'refreshable' if r['refresh'] else 'no refresh token'}")
        return 0
    except oauth.OAuthError as e:
        print(f"verfy oauth: {e}", file=sys.stderr)
        return 1


def _hwkey_attest(args, home: Path) -> int:
    from . import tpmattest
    try:
        if args.action == "attest":
            bundle = tpmattest.attest(home)
            Path(args.out).write_text(json.dumps(bundle, indent=2), "utf-8")
            print(f"Attestation written to {args.out}" + ("" if bundle["ek_cert"] else " (this TPM has no EK certificate in its memory: "
                                                                                       "a verifier cannot tell who made it)"))
            print("Give it to the verifier: verfy hwkey attest-check FILE --ca MAKER_CA.pem --challenge challenge.json")
            return 0
        if args.action == "attest-answer":
            ans = tpmattest.answer(home, json.loads(Path(args.challenge).read_text("utf-8")))
            Path(args.out).write_text(json.dumps(ans), "utf-8")
            print(f"Answer written to {args.out}; give it back to the verifier.")
            return 0
        bundle = json.loads(Path(args.bundle).read_text("utf-8"))
        res = tpmattest.check_bundle(bundle, Path(args.ca) if args.ca else None)
        for st in res["steps"]:
            print(f"  {'ok  ' if st['ok'] else 'FAIL'}  {st['step']}")
        for p in res["problems"]:
            if not any(p == st["step"] for st in res["steps"]):
                print(f"  problem: {p}")
        if not res["ok"]:
            print("NOT attested.")
            return 1
        if args.answer:
            if not args.secret:
                raise SystemExit("verfy hwkey attest-check: --answer needs --secret (written with the challenge)")
            if tpmattest.check_answer(json.loads(Path(args.answer).read_text("utf-8")), Path(args.secret)):
                print(f"ATTESTED: the key {res['thumbprint']} is in a TPM whose EK certificate leads to the CA given.")
                return 0
            print("NOT attested: the answer is not the secret the challenge held (another TPM, or another AK).")
            return 1
        if args.challenge:
            ch, secret = tpmattest.challenge(bundle)
            Path(args.challenge).write_text(json.dumps(ch), "utf-8")
            tpmattest.keep_secret(Path(args.challenge + ".secret"), secret)
            print(f"Challenge written to {args.challenge} (keep {args.challenge}.secret to yourself).")
            print("The computer answers with: verfy hwkey attest-answer CHALLENGE -o answer.json")
        else:
            print("The statement checks; to finish, write a challenge: --challenge challenge.json")
        return 0
    except (tpmattest.AttestError, OSError, ValueError, KeyError) as e:
        print(f"verfy hwkey: {e}", file=sys.stderr)
        return 1


def cmd_mdm(args) -> int:
    """0.79.0: scripts that put Verfy on every computer of a fleet through Jamf, Kandji or Intune (mdm.py)."""
    from . import __version__, mdm
    out = Path(args.out)
    made = mdm.write(args.kind, out, protect=args.protect, version=args.version or __version__)
    for p in made:
        print(f"Wrote {p}")
    if args.kind == "intune":
        print(f"\nIntune: add verfy-intune-install.ps1 as a Win32 app's install command or a platform script (run as SYSTEM, 64-bit),"
              "\nand verfy-intune-detect.ps1 as its detection rule.")
    else:
        print(f"\n{args.kind.capitalize()}: add verfy-{args.kind}.sh as a script in a policy that runs as root.")
    print(f"Each computer gets verfy {args.version or __version__} from verfy-dev/verfy-releases, checked against SHA256SUMS, and "
          "`verfy setup --system --write`: machine-wide hooks running a copy of Verfy only an administrator can change.")
    return 0


def cmd_migrate(args) -> int:
    """0.77.0: move from another agent guard to Verfy (migrate.py)."""
    from . import agents as agentlib
    from . import migrate
    from .cli import _print_setup_done, _setup_finish
    home, cwd = Path.home(), Path.cwd()
    hooks_found = migrate.found(home, cwd)
    if not hooks_found:
        print("No other hook found in the agents' settings here (user and project level). `verfy setup --write` adds Verfy's.")
        return 0
    print("Hooks in the agents' settings that are not Verfy's:")
    for h in hooks_found:
        print(f"  {h['agent'].label:<13} {h['event']:<20} {h['guard'] or 'not a guard Verfy knows'}: {h['command'][:90]}")
        print(f"  {'':<13} {h['path']}")
    if not args.source:
        guards = sorted({h["guard"] for h in hooks_found if h["guard"]})
        print("\nNothing changed. " + (f"To move from {guards[0]}: verfy migrate --from {migrate.slug(guards[0])} --write "
                                       "(or --from all for every guard above)." if guards else
                                       "None of them is a guard Verfy knows; take one out by hand if you mean to."))
        return 0
    items = migrate.plan(home, cwd, args.source)
    if not items:
        print(f"\nNo hook above belongs to {', '.join(args.source)}.")
        return 1
    print()
    for it in items:
        for c in it["removed"]:
            print(f"{'Take out' if not args.write else 'Taken out'}  {c[:90]}\n            from {it['path']}")
    if not args.write:
        print("\nNothing changed yet. Add --write to take these out (a backup of each file is kept) and add Verfy's hooks.")
        return 0
    done = agentlib.apply(items)
    if any(i["state"] == "error" for i in done):
        _print_setup_done(done)
        return 1
    print("\nNow Verfy's hooks:")
    args.undo = args.system = args.sandbox_terminal = False
    args.agent, args.project, args.hooks_only = None, False, True
    agents = agentlib.found(home)
    which = __import__("shutil").which("verfy")
    plan = agentlib.plan(agents, home, cwd, False, which or "verfy", launch=agentlib.launcher(which, agentlib.stage(args)))
    print("The other guard's own rules were not read or moved. Add what it blocked and Verfy does not with `verfy policy`, "
          "and check a command with `verfy check`.")
    return _setup_finish(args, [i for i in plan if i["kind"] == "hook"])


def cmd_hookd(args) -> int:
    """0.72.0: the hook daemon (hookd.py)."""
    from . import hookd
    from .cli import verfy_home
    home = verfy_home()
    if args.action == "run":
        return hookd.Daemon(home).serve()
    if args.action == "native":
        return _hookd_native(home, args.path)
    if args.action == "native-off":
        dest = hookd.native_path(home)
        home.mkdir(parents=True, exist_ok=True)
        (home / hookd.NATIVE_OFF).write_text("off\n", "utf-8")  # 0.85.0: setup does not put it back
        (home / hookd.OWN).unlink(missing_ok=True)
        if os.path.exists(dest):
            os.unlink(dest)
            print(f"Removed {dest}. Run `verfy setup --write` so the hooks start Verfy without it.")
        else:
            print("The client without Python is not installed, and setup will not install it.")
        return 0
    if args.action == "enable":
        home.mkdir(parents=True, exist_ok=True)
        (home / hookd.OFF).unlink(missing_ok=True)
        (home / hookd.ENABLED).write_text("on\n", "utf-8")
        if not hookd.status(home)["running"]:
            hookd.start(home)
            for _ in range(100):
                if hookd.status(home)["running"]:
                    break
                time.sleep(0.1)
    if args.action in ("disable", "stop"):
        if args.action == "disable":
            (home / hookd.ENABLED).unlink(missing_ok=True)
            if home.is_dir():
                (home / hookd.OFF).write_text("off\n", "utf-8")  # 0.85.0: setup leaves it off from now on
        hookd.call(home, ["stop"], b"", op="stop", timeout=5)
    st = hookd.status(home)
    if args.json:
        print(json.dumps(st))
    else:
        print(f"Hook daemon: {'running' if st['running'] else 'not running'}" + (f" (pid {st['pid']}, verfy {st['version']})" if st["running"] else "")
              + f"; {'on: verfy hook is answered from memory' if st['enabled'] else 'off: verfy hook starts Verfy each time'}")
        print(f"Hook client: {hookd.native_state(home)}")
    return 0 if args.action != "enable" or st["running"] else 1


def _hookd_native(home, path: str | None) -> int:
    """0.83.0: install verfy-hook, the hook client without Python (built from native/verfy-hook, attached to each
    release with its SHA-256), into Verfy's folder, and turn the daemon on."""
    from . import hookd
    if not path:
        # 0.85.0: the one in this package
        for mark in (hookd.NATIVE_OFF, hookd.OFF, hookd.OWN):
            (home / mark).unlink(missing_ok=True)
        why = hookd.why_python(home)
        if why is None and hookd.adopt(home) is None:
            why = "the client in this package does not run here"
        if why:
            print(f"The hook stays the Python one: {why}.")
            return 1
        (home / hookd.ENABLED).write_text("on\n", "utf-8")
        print(f"The client without Python is installed: {hookd.native_path(home)}")
        print("Run `verfy setup --write` so each agent's hook starts it.")
        return 0
    version = hookd.native_version(path)
    if version is None:
        print(f"{path} is not a verfy-hook that speaks this Verfy's protocol ({hookd.PROTOCOL}); nothing was changed.", file=sys.stderr)
        return 1
    dest = hookd.native_path(home)
    if hookd.put(path, dest) is None:
        print(f"{path} could not be put in {dest}; nothing was changed.", file=sys.stderr)
        return 1
    for mark in (hookd.NATIVE_OFF, hookd.OFF):
        (home / mark).unlink(missing_ok=True)
    (home / hookd.OWN).write_text(hookd._digest(dest) + "\n", "ascii")  # 0.85.0: setup keeps this one
    (home / hookd.ENABLED).write_text("on\n", "utf-8")
    print(f"Installed {version} as {dest}; the hook daemon is on.")
    print("Run `verfy setup --write` so each agent's hook starts it. When the daemon does not answer, it runs the Python")
    print("hook as before, and a call it cannot get an answer for is refused.")
    return 0


def cmd_protect(args) -> int:
    """0.73.0: Verfy's own files locked by the operating system (protect.py); 0.74.0: with sudo, a lock only an
    administrator can take off (Linux and macOS)."""
    from . import protect
    if args.action in ("on", "off"):
        if args.signer and not protect.elevated():
            print("verfy protect on --signer: needs an administrator: sudo verfy protect on --signer", file=sys.stderr)
            return 1
        try:
            protect.turn(args.action == "on", system=protect.elevated() and args.action == "on", signer=bool(args.signer))
        except PermissionError as e:
            print(f"verfy protect {args.action}: {e}", file=sys.stderr)
            return 1
    st = protect.status()
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print(f"Protection    {'on' if st['on'] else 'off'}")
    for f in st["files"]:
        state = "locked, administrator only" if f.get("admin") else "locked" if f["locked"] else "unlocked"
        print(f"  {state:<26}  {f['file']}")
    admin = bool(st["files"]) and all(f.get("admin") for f in st["files"])
    sysl = st.get("system")
    if sysl:
        print(f"Administrator's copy  {sysl['folder']}" + ("  (cannot be read: nothing runs)" if sysl.get("broken") else ""))
        print("  The hook takes the policy from there, whatever is in your Verfy folder.")
        sig = sysl.get("signer")
        if sig:
            print(f"  Signer: {'running, ' + sig['kid'] if sig.get('running') else 'NOT running: ' + str(sig.get('error'))}"
                  " (your account cannot read the signing key)")
    if st["on"] and admin:
        print("Only an administrator can change these files now, not your account or an agent running as it.")
        print("  Verfy's own changes to them (verfy policy use, verfy key rotate...) need sudo verfy protect off first.")
    elif st["on"] and st.get("elevated"):
        print("This runs as an administrator: an administrator can still replace or delete these files; the lock is for your own account.")
    if st["on"] and not admin and sys.platform.startswith("linux"):
        print("On Linux this is read-only only: a rename over the file from Verfy's folder still works without an administrator;")
        print("  sudo verfy protect on locks them so that only an administrator can change them (the immutable flag).")
    elif st["on"] and not admin and sys.platform == "darwin":
        print("Your account can take this flag off again; sudo verfy protect on sets the one only an administrator can.")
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
