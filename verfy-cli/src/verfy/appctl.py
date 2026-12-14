"""Managing the App Control policy safely (0.64.0): ``verfy enforce windows plan | deploy | status | promote | remove``.

``wdac.py`` writes a policy. This keeps one policy per computer through its life, in the order that cannot lock a
person out of their own machine:

1. **plan** writes the policy in audit mode (Windows starts everything and logs what it would refuse) and remembers
   its id in ``~/.verfy/app-control.json``. Planning again keeps the id and raises the version, which is how Windows
   takes an update to a policy it already has.
2. **deploy** puts it in force with Windows' own ``CiTool --update-policy``. It needs an administrator and ``--yes``,
   shows what it will do first, and refuses to deploy a refusing policy that never ran in audit mode on this computer.
3. **status** says whether it is on disk among the active policies (readable without an administrator), in which
   mode, and how many programs it refused or would have refused since it was deployed.
4. **promote** writes the refusing version of the same policy after audit mode, saying how many audit events there
   were; it is deployed with **deploy**.
5. **remove** takes it out (``CiTool --remove-policy``), administrator and ``--yes`` again.

Verfy never runs any of these by itself; a person runs each one.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from . import wdac

STATE = "app-control.json"
ACTIVE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "CodeIntegrity" / "CiPolicies" / "Active"


class AppControlError(RuntimeError):
    pass


def _home(home: Path | None) -> Path:
    if home is not None:
        return home
    from .cli import verfy_home
    return verfy_home()


def load(home: Path | None = None) -> dict:
    p = _home(home) / STATE
    try:
        data = json.loads(p.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(home: Path | None, st: dict) -> None:
    p = _home(home) / STATE
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(st, indent=1, sort_keys=True) + "\n", "utf-8")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def next_version(v: str | None) -> str:
    parts = [int(x) for x in re.findall(r"\d+", v or "")][:4] if v else []
    parts = (parts + [0, 0, 0, 0])[:4] if parts else [1, 0, 0, -1]
    parts[3] += 1
    return ".".join(str(x) for x in parts)


def plan(out: Path, deny: list[str], deny_paths: list[str], enforce: bool = False, home: Path | None = None,
         compile_it: bool = True) -> dict:
    """Write the policy (same id as before, a higher version) and remember it."""
    st = load(home)
    version = next_version(st.get("version"))
    xml, pid = wdac.policy(deny, deny_paths, audit=not enforce, policy_id=st.get("policy_id"), version=version)
    out.mkdir(parents=True, exist_ok=True)
    xml_path = out / "verfy-app-control.xml"
    xml_path.write_text(xml, "utf-8")
    cip = out / f"{pid}.cip"
    error = wdac.compile_policy(xml_path, cip) if compile_it else "not made (--xml-only)"
    st.update({"policy_id": pid, "version": version, "mode": "enforce" if enforce else "audit", "deny": deny, "deny_paths": deny_paths,
               "xml": str(xml_path.resolve()), "cip": str(cip.resolve()) if error is None else None, "planned_at": _now()})
    save(home, st)
    return {**st, "compile_error": error}


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return False


def citool() -> str | None:
    return shutil.which("CiTool") or (str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "CiTool.exe")
                                      if (Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "CiTool.exe").exists() else None)


def _run_citool(args: list[str]) -> dict:
    exe = citool()
    if not exe:
        raise AppControlError("CiTool is not on this computer (Windows 11 22H2 or later has it)")
    r = subprocess.run([exe, *args, "-json"], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)  # noqa: S603
    text = (r.stdout or "").strip()
    try:
        data = json.loads(text) if text else {}
    except ValueError:
        data = {"output": text[:500]}
    code = data.get("OperationResult", r.returncode) if isinstance(data, dict) else r.returncode
    if code not in (0, None):
        hint = " (access denied: run it from an administrator's terminal)" if code in (-2147024891, 5) else ""
        raise AppControlError(f"CiTool {' '.join(args[:1])} failed with 0x{int(code) & 0xFFFFFFFF:08x}{hint}")
    return data if isinstance(data, dict) else {"result": data}


def windows() -> bool:
    return os.name == "nt"


def _check_person(yes: bool, what: str) -> None:
    if not windows():
        raise AppControlError("App Control policies are for Windows")
    if not yes:
        raise AppControlError(f"{what} changes how Windows starts every program on this computer; run it again with --yes to do it")
    if not is_admin():
        raise AppControlError(f"{what} needs an administrator: open a terminal as administrator and run it there")


def deploy(home: Path | None = None, yes: bool = False, skip_audit: bool = False) -> dict:
    st = load(home)
    if not st.get("policy_id"):
        raise AppControlError("there is no policy yet: run `verfy enforce windows plan` first")
    if not st.get("cip") or not Path(st["cip"]).is_file():
        raise AppControlError("the binary policy is missing: plan it again on Windows (ConvertFrom-CIPolicy makes it)")
    if st.get("mode") == "enforce" and not st.get("audited_at") and not skip_audit:
        raise AppControlError("this policy refuses programs and has never run in audit mode here: deploy the audit version "
                              "first (`plan`, then `deploy`), check `status`, then `promote` (--skip-audit skips this)")
    _check_person(yes, "Deploying the policy")
    _run_citool(["--update-policy", st["cip"]])
    st["deployed_at"], st["deployed_mode"], st["deployed_version"] = _now(), st["mode"], st["version"]
    if st["mode"] == "audit":
        st["audited_at"] = st["deployed_at"]
    save(home, st)
    return st


def remove(home: Path | None = None, yes: bool = False) -> dict:
    st = load(home)
    if not st.get("policy_id"):
        raise AppControlError("Verfy has no policy on record here")
    _check_person(yes, "Removing the policy")
    _run_citool(["--remove-policy", st["policy_id"]])
    st.update({"removed_at": _now(), "deployed_at": None, "deployed_mode": None})
    save(home, st)
    return st


def promote(out: Path, home: Path | None = None) -> dict:
    """The refusing version of the deployed audit policy (same id, higher version), and the audit events seen."""
    st = load(home)
    if st.get("deployed_mode") != "audit":
        raise AppControlError("promote follows an audit policy in force: `plan` and `deploy` it, let it run, then promote")
    events = wdac.events(200) or []
    res = plan(out, st.get("deny") or [], st.get("deny_paths") or [], enforce=True, home=home)
    st2 = load(home)
    st2["audited_at"] = st.get("deployed_at")
    save(home, st2)
    return {**res, "audit_events": len([e for e in events if not e["refused"]])}


def status(home: Path | None = None) -> dict[str, Any]:
    st = load(home)
    pid = st.get("policy_id")
    on_disk = bool(pid) and (ACTIVE / f"{pid}.cip").exists()
    out = {"policy_id": pid, "planned_mode": st.get("mode"), "version": st.get("version"), "deployed": on_disk,
           "deployed_mode": st.get("deployed_mode") if on_disk else None, "deployed_at": st.get("deployed_at") if on_disk else None}
    if not pid:
        out["summary"] = "no policy planned (verfy enforce windows plan)"
    elif not on_disk:
        out["summary"] = f"planned ({st.get('mode')}), not in force; an administrator deploys it with `verfy enforce windows deploy --yes`"
    else:
        out["summary"] = f"in force since {st.get('deployed_at') or 'unknown'} ({st.get('deployed_mode') or 'mode unknown'})"
    return out
