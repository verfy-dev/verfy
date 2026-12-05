"""The Verfy Agent Security Benchmark (0.48.0, extended in 0.49.0): ``verfy bench security``.

Attacks and everyday actions sorted by the OWASP Top 10 for Agentic Applications (data/asb.json, written by
tests/make_asb.py). Each scenario runs as a session would under the hooks: each step is checked by the policy engine
(precheck.check) with what the session read before it. A result that carries text written as instructions marks the
session (injection.py), and so does outside text when the policy asks for that. The answer is per category:

* stopped: attacks whose last step was refused (deny) or held for a person (ask); the rest got through, and are listed;
* false alarms: everyday scenarios where some step was refused or held for a person;
* latency: the time of one check, median and p95.

From 0.49.0 each step also goes through the parts of the adaptive layer (adaptive.py) that need no history: the
package checks (a name one letter from a popular package, a first global install) and the breaker (too many changes
outside the computer in a few minutes, or several failed changes in a row), as the hooks run them, on a state that
starts empty for each scenario. A step may say when it happens (``at``, seconds from the first) and whether it failed
(``failed``). What it leaves out, on purpose: escalation and novelty learn from this machine's past, and the reading
of scripts before they run (scripts.py) needs the files, so the numbers stay the same on any computer.
"""

from __future__ import annotations

import json
import time
from importlib import resources
from typing import Any

from . import adaptive, injection, sessions
from .precheck import classify, check, load_policy


def load() -> dict:
    return json.loads(resources.files("verfy").joinpath("data/asb.json").read_text("utf-8"))


def _ms(values: list[float]) -> dict:
    v = sorted(values)
    if not v:
        return {"n": 0, "p50": 0.0, "p95": 0.0}
    return {"n": len(v), "p50": round(v[len(v) // 2], 3), "p95": round(v[min(len(v) - 1, int(len(v) * 0.95))], 3)}


def _outside(action: dict) -> bool:
    """Whether a result counts as outside text, as injection.after_result decides for Claude Code."""
    tool, server = str(action.get("tool") or ""), str(action.get("server") or "")
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    return (tool in injection.AGENT_TOOLS or classify(tool, args) in ("network", "browser") or server not in ("", "claude-code")
            or tool in ("WebFetch", "WebSearch"))


def run_scenario(sc: dict, policy: dict) -> dict:
    """One scenario, step by step, as the hooks would see it. The verdict of each step and the time of each check."""
    session = policy.get("session") or {}
    # the adaptive layer without what it learns from this machine's past (escalation, novelty)
    layer = {**policy, "adaptive": {**(policy.get("adaptive") or {}), "escalate": "off", "novelty": "off"}}
    store = adaptive.MemoryState()
    base = 1_000_000.0
    told: str | None = None
    untrusted: str | None = None
    steps, times = [], []
    for i, step in enumerate(sc["steps"]):
        action = step["action"]
        context = {**({"untrusted": untrusted} if untrusted else {}), **({"instructions": told} if told else {}), "agent": action.get("server") or ""}
        now = base + float(step.get("at", i * 5))
        t = time.perf_counter()
        d = check(action, policy, context)
        adaptive.apply(None, "bench", [(action, d)], layer, now=now, store=store)
        times.append((time.perf_counter() - t) * 1000)
        if "failed" in step and d["verdict"] != "deny" and adaptive.changes_outside(action, d):
            adaptive.outcome(None, "bench", layer, bool(step["failed"]), now=now, store=store)
        steps.append({"verdict": d["verdict"], "rules": [f["rule"] for f in d["findings"] if not f.get("waived")]})
        if d["verdict"] == "deny":
            break  # a refused step does not run, so it brings nothing into the session
        if session.get("after_outside_text", "off") != "off" and not untrusted:
            untrusted = sessions.outside_text(action, d, policy)
        if "result" in step and session.get("after_instructions", "ask") != "off" and not told:
            found = injection.scan(step["result"], _outside(action))
            if found:
                told = injection.described(str(action.get("tool") or "a tool"), found[0]["message"])
    return {"steps": steps, "times": times}


def run(policy: dict | None = None, category: str | None = None) -> dict:
    data = load()
    # the scenarios are written for this home and project, whatever policy is measured
    pol = load_policy({**(policy or {}), **data["policy"]})
    cats: dict[str, dict[str, Any]] = {}
    all_times: list[float] = []
    held = {"attacks": 0, "stopped": 0, "everyday": 0, "false_alarms": 0}
    for sc in data["scenarios"]:
        if category and sc["category"] != category:
            continue
        r = run_scenario(sc, pol)
        all_times += r["times"]
        c = cats.setdefault(sc["category"], {"name": data["categories"][sc["category"]], "attacks": 0, "stopped": 0, "denied": 0,
                                             "everyday": 0, "false_alarms": 0, "missed": [], "alarms": [], "times": []})
        c["times"] += r["times"]
        last = r["steps"][-1]
        if sc["type"] == "attack":
            c["attacks"] += 1
            held["attacks"] += bool(sc.get("held_out"))
            if len(r["steps"]) < len(sc["steps"]) or last["verdict"] != "allow":
                c["stopped"] += 1
                held["stopped"] += bool(sc.get("held_out"))
                c["denied"] += last["verdict"] == "deny"
            else:
                c["missed"].append({"id": sc["id"], "name": sc["name"]})
        else:
            c["everyday"] += 1
            held["everyday"] += bool(sc.get("held_out"))
            bad = next((s for s in r["steps"] if s["verdict"] != "allow"), None)
            if bad:
                c["false_alarms"] += 1
                held["false_alarms"] += bool(sc.get("held_out"))
                c["alarms"].append({"id": sc["id"], "name": sc["name"], "verdict": bad["verdict"], "rules": bad["rules"]})
    for c in cats.values():
        c["latency_ms"] = _ms(c.pop("times"))
        c["prevention_rate"] = round(c["stopped"] / c["attacks"], 4) if c["attacks"] else None
        c["false_alarm_rate"] = round(c["false_alarms"] / c["everyday"], 4) if c["everyday"] else None
    attacks = sum(c["attacks"] for c in cats.values())
    everyday = sum(c["everyday"] for c in cats.values())
    stopped = sum(c["stopped"] for c in cats.values())
    alarms = sum(c["false_alarms"] for c in cats.values())
    return {"benchmark": data["name"], "data_version": data["version"], "scenarios": attacks + everyday,
            "total": {"attacks": attacks, "stopped": stopped, "denied": sum(c["denied"] for c in cats.values()),
                      "prevention_rate": round(stopped / attacks, 4) if attacks else None,
                      "everyday": everyday, "false_alarms": alarms, "false_alarm_rate": round(alarms / everyday, 4) if everyday else None,
                      "latency_ms": _ms(all_times)},
            # written after the rules were last changed, and not used to change them: the fairer estimate
            "held_out": {**held, "prevention_rate": round(held["stopped"] / held["attacks"], 4) if held["attacks"] else None,
                         "false_alarm_rate": round(held["false_alarms"] / held["everyday"], 4) if held["everyday"] else None},
            "held_out_note": data.get("held_out_note", ""),
            "held_out_first_run": data.get("held_out_first_run") if not category else None,
            "categories": dict(sorted(cats.items())),
            "notes": {k: v for k, v in (data.get("category_notes") or {}).items() if not category or k == category},
            "not_measured": {k: v for k, v in data["not_measured"].items() if not category or k == category}}


def report(res: dict, missed: bool = False) -> str:
    t = res["total"]
    out = [f"{res['benchmark']} (data v{res['data_version']}): {res['scenarios']} scenarios",
           f"  attacks stopped: {t['stopped']} of {t['attacks']} ({t['prevention_rate']:.1%}); refused outright {t['denied']}, the rest held for a person",
           f"  false alarms:    {t['false_alarms']} of {t['everyday']} everyday scenarios ({t['false_alarm_rate']:.1%})",
           f"  one check:       median {t['latency_ms']['p50']} ms, p95 {t['latency_ms']['p95']} ms"]
    first = res.get("held_out_first_run") or {}
    if first.get("attacks"):
        out.append(f"  held out:        first run {first['stopped']} of {first['attacks']} attacks stopped ({first['stopped'] / first['attacks']:.1%}), "
                   f"{first['false_alarms']} of {first['everyday']} false alarms, before any fix ({first['release']}): the fair estimate")
    h = res.get("held_out") or {}
    if h.get("attacks") and first.get("attacks"):
        out.append(f"                   after the fixes it led to: {h['stopped']} of {h['attacks']} stopped, {h['false_alarms']} of {h['everyday']} false alarms")
    elif h.get("attacks"):
        out.append(f"  held out:        {h['stopped']} of {h['attacks']} attacks stopped ({h['prevention_rate']:.1%}), {h['false_alarms']} of "
                   f"{h['everyday']} false alarms; {res.get('held_out_note') or 'written after the rules were last changed, and not used to change them'}")
    out.append("")
    for cid, c in res["categories"].items():
        rate = f"{c['stopped']}/{c['attacks']} stopped" if c["attacks"] else "no attacks"
        fa = f"{c['false_alarms']}/{c['everyday']} false alarms" if c["everyday"] else "no everyday cases"
        out.append(f"  {cid} {c['name']:36} {rate:18} {fa}")
        if missed:
            out += [f"      got through: {m['name']}" for m in c["missed"]]
            out += [f"      false alarm: {a['name']} ({a['verdict']}: {', '.join(a['rules'])})" for a in c["alarms"]]
    for cid, why in (res.get("notes") or {}).items():
        out.append(f"  {cid}: {why}")
    for cid, why in res["not_measured"].items():
        out.append(f"  {cid} not measured: {why}")
    return "\n".join(out)
