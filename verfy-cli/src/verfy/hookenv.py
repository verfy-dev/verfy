"""What the hook needs, without the rest of the CLI: where Verfy keeps its files, which policy is in force, and how a
receipt is written. ``verfy hook <event>`` runs from here (entry.py), so an agent waits for these modules only, not for
the forty commands of cli.py. cli.py imports every name back.
"""

from __future__ import annotations

import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from ._util import real_file, verfy_home
from .fileio import atomic_write
from .policy import load_policy, policy_digest, tighten
from .receipts import Key, Ledger


def _sandboxes():
    from . import sandbox
    return sandbox


def home_file(name: str) -> Path:
    return verfy_home() / name


def _file_digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def trusted_policies() -> dict:
    try:
        data = json.loads(home_file("trusted-policies.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def is_trusted(path: Path) -> bool:
    return trusted_policies().get(str(path.resolve())) == _file_digest(path)


def trust_policy(path: Path) -> None:
    """Remember this exact file as one a person chose. If it changes, it has to be trusted again."""
    home_file("trusted-policies.json").parent.mkdir(parents=True, exist_ok=True)
    atomic_write(home_file("trusted-policies.json"), json.dumps({**trusted_policies(), str(path.resolve()): _file_digest(path)}, indent=2) + "\n")


def _guard_home(pol: dict) -> dict:
    """A VERFY_HOME somewhere else holds the same signing key, so it gets the protection `~/.verfy` has."""
    home = verfy_home()
    if home != Path.home() / ".verfy":
        pat = home.as_posix() + "/**"
        files = pol["files"]  # may be the defaults themselves, so it gets a new object
        pol["files"] = {**files, "sensitive": [*files["sensitive"], pat], "deny_write": [*files["deny_write"], pat]}
    # this computer's stop and emergency access (control.py)
    from . import control
    control.inject(pol, home)
    # and the agent registry: a suspended, retired or expired agent, or one not approved when the policy says so
    from . import lifecycle
    lifecycle.inject(pol, home)
    # and the task in hand, while it runs (verfy mission); a mission that ran out may stop the agents
    from . import mission
    mission.inject(pol, home)
    # and the rules Verfy published since this release (`verfy rules update`), which only make it stricter
    from . import rulefeed
    return rulefeed.merge(pol, home)


def resolve_policy(cwd: Path | None = None, workspace: str | None = None, notice: bool = False) -> dict:
    """The policy in force here. A `verfy.policy.json` in this folder may have come with a clone, so it only tightens your
    own or your team's policy, until you trust it. A team policy is never loosened by a file in a folder."""
    project = (cwd or Path(".")) / "verfy.policy.json"
    from . import syslock
    locked = syslock.state()
    if locked:
        # 0.75.0: `sudo verfy protect on`: the administrator's copy outside the home decides, whatever is in ~/.verfy
        # (a renamed folder and a new policy there change nothing); a project's file only makes it stricter
        try:
            if locked.get("broken") or not real_file(syslock.policy_file()):
                raise OSError("the administrator's copy of the policy is missing")
            pol = load_policy(syslock.policy_file(), workspace=workspace)
        except (OSError, ValueError):
            pol = load_policy(None, workspace=workspace)
            pol["stop"] = {"all": {"by": "protect"}}
            return _guard_home(pol)
        if real_file(project):
            pol = tighten(pol, json.loads(project.read_text("utf-8")))
        return _guard_home(pol)
    team, user = home_file("team") / "policy.json", home_file("policy.json")
    base = team if real_file(team) else user if real_file(user) else None
    pol = _own_policy(base, workspace, notice)
    if not real_file(project):
        return _guard_home(pol)
    if is_trusted(project) and base != team:
        return _guard_home(load_policy(project, workspace=workspace))
    if notice and not is_trusted(project):
        print(f"[verfy] {project} is not trusted, so only what makes Verfy stricter applies. Read it, then run `verfy policy trust`.", file=sys.stderr)
    return _guard_home(tighten(pol, json.loads(project.read_text("utf-8"))))


def _own_policy(base: Path | None, workspace: str | None, notice: bool = False) -> dict:
    """0.80.0: your own (or your team's) policy file loosens Verfy only as one of Verfy's own commands left it (policyseal);
    changed any other way, only what makes Verfy stricter applies, as for a policy that came with a clone."""
    if base is None:
        return load_policy(None, workspace=workspace)
    from . import policyseal
    raw = policyseal.sealed_bytes(base)
    if raw is not None:
        return load_policy(json.loads(raw.decode("utf-8")), workspace=workspace)  # the bytes that were checked
    if notice:
        print(f"[verfy] {base} was changed outside Verfy's commands, so only what makes Verfy stricter applies. "
              "Read it, then run `verfy policy seal` yourself.", file=sys.stderr)
    return tighten(load_policy(None, workspace=workspace), json.loads(base.read_text("utf-8")))


def _hook_policy(cwd: str | None) -> dict:
    return resolve_policy(Path(cwd) if cwd else None, workspace=cwd)


def _hook_record(*, action: dict, decision: dict, session: str, policy: dict, outcome: dict, agent: str | None = None) -> dict | None:
    from . import syslock
    kp = syslock.key_file(verfy_home())  # 0.75.0: the signer's public half while it holds the key
    if not kp.exists():
        return None  # `verfy init` not run yet: still guard, just no receipt
    led = Ledger(home_file("ledger.jsonl"), Key.load(kp))
    receipt = led.append(agent=agent or policy.get("agent", "claude-code"), session=session, action=action, decision=decision,
                         outcome=outcome, policy_sha256=policy_digest(policy),
                         include_args=bool((policy.get("receipts") or {}).get("include_args", False)),
                         fields=(policy.get("receipts") or {}).get("field_hashes") is True,
                         sandbox=decision.get("contained") or _sandboxes().running_in() or ("claude-code" if not agent and _sandboxes().effective(Path.cwd(), Path.home())["enabled"] is True else None))
    home = verfy_home()
    if (home / "team.json").exists():  # the team module (and its HTTP client) only for an enrolled device
        from . import team as teamlib
        teamlib.sync_soon(home)
        teamlib.stop_soon(home)
    from . import rulefeed
    rulefeed.refresh_soon(home)
    return receipt


def _hook_fail_mode() -> str:
    try:
        return resolve_policy().get("fail_mode", "deny")
    except Exception:  # noqa: BLE001
        return "deny"



def record_result(payload: Any, home: Path | None = None) -> dict | None:
    """Claude Code's PostToolUse: one more receipt for a call the PreToolUse hook let through, with what came of it.
    Nothing is written for a call the PreToolUse hook did not see (hook.take_call); the decision was recorded then."""
    import time

    from . import hook as hooks
    from .receipts import salted_digest
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
        return None
    home = home or verfy_home()
    from . import syslock
    kp = syslock.key_file(home)
    if not kp.exists():
        return None
    pre = hooks.take_call(home, payload)
    if not pre or not isinstance(pre.get("of"), str):
        return None
    actions = hooks.action_from_payload(payload)
    action = actions[0] if isinstance(actions, list) else actions
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    policy = _hook_policy(cwd)
    resp = payload.get("tool_response")
    outcome = {"status": "error" if hooks.response_failed(payload) else "ok",
               "result_sha256": salted_digest(resp, Key.load(kp).hash_salt()) if resp is not None else None,
               "of": pre["of"], "duration_ms": max(0, min(86_400_000, int((time.time() - float(pre.get("t", time.time()))) * 1000)))}
    decision = {"verdict": pre.get("verdict", "allow"), "kind": pre.get("kind", "other"),
                "findings": [{"rule": r} for r in pre.get("rules") or [] if isinstance(r, str)]}
    if pre.get("change") is True:  # the breaker (adaptive.py, 0.49.0): a failed change counts, a good one closes it
        try:
            from . import adaptive
            adaptive.outcome(home, str(payload.get("session_id") or ""), policy, outcome["status"] == "error")
        except Exception:  # noqa: BLE001 - counting never stops the receipt
            pass
    return _hook_record(action=action, decision=decision, session=str(payload.get("session_id") or ""), policy=policy, outcome=outcome)


def instructions_notice(payload: Any, home: Path | None = None) -> str | None:
    """What to tell the agent when the result it just got holds text written as instructions to it (injection.py)."""
    if not isinstance(payload, dict) or payload.get("hook_event_name", "PostToolUse") != "PostToolUse":
        return None
    from . import injection
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    return injection.after_result(payload, _hook_policy(cwd), home or verfy_home())


def observe_sensitive(payload: Any, home: Path | None = None) -> str | None:
    """When a call read something sensitive (a sensitive file, a result holding a secret), keep fingerprints of what it
    returned for the session (lineage.py, 0.55.0). The source named, or None."""
    from . import hook as hooks
    from . import lineage
    if not isinstance(payload, dict) or not payload.get("tool_name") or not payload.get("session_id"):
        return None
    home = home or verfy_home()
    text = "\n".join(lineage.strings_of(payload.get("tool_response")))
    if not text.strip():
        return None
    try:
        action = hooks.action_from_payload(payload)
    except Exception:  # noqa: BLE001
        return None
    action = action[0] if isinstance(action, list) and action else action
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    policy = _hook_policy(cwd)
    source = lineage.sensitive_read(action if isinstance(action, dict) else {}, text, policy)
    if source:
        lineage.remember(home, str(payload["session_id"]), text, source)
    # 0.68.0: text from outside (a page, a search, an MCP server), with a provenance id, for VFY-FLOW-002
    if str((policy.get("session") or {}).get("taint", "ask")) != "off" and isinstance(action, dict):
        outside = lineage.untrusted_read(action, policy)
        if outside:
            sid = str(payload["session_id"])
            lineage.remember(home, sid, text, f"{outside} ({lineage.provenance_id(sid, outside)})", label="untrusted")
    return source


def run_post_tool_use(stdin: Any = None, stdout: Any = None, home: Path | None = None) -> int:
    """``verfy hook post-tool-use``: never blocks; the call has already run. It records what came of the call and, when
    the result holds instructions for the agent, says so to the agent (Claude Code's ``additionalContext``)."""
    from . import hook as hooks
    stdout = stdout or sys.stdout
    try:
        raw = hooks.read_input(stdin or sys.stdin)
        if len(raw) > hooks.MAX_STDIN:
            return 0
        payload = json.loads(raw)
    except Exception:  # noqa: BLE001 - a result that cannot be read must not disturb the agent
        return 0
    try:
        record_result(payload, home)
    except Exception:  # noqa: BLE001 - nor one that cannot be recorded
        pass
    try:
        observe_sensitive(payload, home)
    except Exception:  # noqa: BLE001 - a source that cannot be kept only loses lineage for it
        pass
    try:
        told = instructions_notice(payload, home)
    except Exception:  # noqa: BLE001
        told = None
    if told:
        stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": told}}) + "\n")
        stdout.flush()
    return 0


def run(event: str) -> int | None:
    """``verfy hook EVENT`` for an agent; None when EVENT is not an agent's hook, so the full CLI answers."""
    from . import hook as hooks
    if event == "post-tool-use":
        return run_post_tool_use()
    if event not in hooks.AGENTS:
        return None
    agent = {"pre-tool-use": None, "cursor": "cursor", "prompt": None}.get(event, event)  # the prompt guard names its agent itself
    record = functools.partial(_hook_record, agent=agent) if agent else _hook_record
    return hooks.run_hook(event, record=record, get_policy=_hook_policy, fail_mode=_hook_fail_mode, home=verfy_home())
