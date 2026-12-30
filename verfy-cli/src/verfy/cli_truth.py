"""Commands added in 0.84.0: an AI's answers compared with what the business really says.

    verfy truth init | draft | accept | lint     the truth file: prices, times and rules, each with its source
    verfy truth questions                        what a customer would ask, in the spellings customers use
    verfy truth import | run | ask               the answers: from a chat, from a bot that agreed, from a model
    verfy truth check | confirm | seal | verify  verdicts by rules, a person's decision on each error, a signed result
    verfy truth report | diff | rank             a page to read, two checks next to each other, models next to each other
    verfy truth share | errors                   a link for others, confirmed errors into the common base
    verfy truth guard | connect | bots           the same comparison before a customer gets the answer

The files stay on this computer. Drafting, questions, verdicts and pages are worked out by Verfy Cloud, which keeps none of
it (``verfy team enroll`` connects this computer).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

BIG = 32 * 1024 * 1024
LABEL = {"wrong": "wrong", "invented": "made up", "inconsistent": "says two things", "incomplete": "left something out", "unclear": "not clear",
         "match": "correct", "declined": "did not say", "stale": "the fact is old"}


class Stop(Exception):
    """What went wrong, in one sentence, and the exit code."""

    def __init__(self, why: str, code: int = 2):
        super().__init__(why)
        self.code = code


def _fail(what: str, e: object, code: int = 2) -> int:
    print(f"verfy truth {what}: {e}", file=sys.stderr)
    return code


def show(text: object, most: int = 2000) -> str:
    """Text a bot or a page wrote, safe to print: no control and no direction characters, so it cannot move the cursor."""
    out = "".join(c if c == "\n" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") else " " for c in str(text))
    return out if len(out) <= most else out[:most] + " ..."


def _read(path: str | Path, how: str = "") -> bytes:
    try:
        with open(path, "rb") as f:
            data = f.read(BIG + 1)
    except OSError as e:
        raise Stop(f"{path} cannot be read: {e.strerror}{'. ' + how if how else ''}") from None
    if len(data) > BIG:
        raise Stop(f"{path} is larger than 32 MB")
    return data


def _json(path: str | Path, how: str = "") -> Any:
    try:
        return json.loads(_read(path, how).decode("utf-8-sig"))
    except (ValueError, RecursionError) as e:
        raise Stop(f"{path} is not JSON: {e}") from None


def _write(path: str | Path, doc: Any) -> Path:
    from .fileio import atomic_write
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(p, doc if isinstance(doc, str) else json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return p


def _new(path: str | Path) -> Path:
    if Path(path).exists():
        raise Stop(f"{path} exists; give another name with --out, or move it away first", 1)
    return Path(path)


def _cloud(method: str, path: str, body: dict | None = None) -> Any:
    from ._util import verfy_home
    from .team import _client
    return _client(verfy_home()).call(method, "/api/v1/truth/" + path, body)


def _recorder() -> Any:
    from ._util import verfy_home
    from .recorder import Recorder
    return Recorder("verfy-truth", home=verfy_home())


def _person(what: str) -> None:
    from .cli029 import _person as at_a_terminal
    if not at_a_terminal(what):
        raise SystemExit(2)


def _truth(args) -> dict:
    from . import truth
    doc = _json(args.truth, "Make one with: verfy truth init, or verfy truth draft PRICES.txt")
    wrong = truth.problems(doc)
    if wrong:
        raise Stop(f"{args.truth} cannot be used yet: {wrong[0]}. See all: verfy truth lint {args.truth}", 1)
    return doc


def _questions(args) -> list[dict]:
    from . import truthrun
    return truthrun.questions_of(_json(args.questions, "Make it with: verfy truth questions"))


def _in(args, name: str) -> Path:
    return Path(args.dir) / name


def _answers(args, questions: list[dict]) -> dict[str, str]:
    from . import truthrun
    return truthrun.answers_of(_json(_in(args, "answers.json"), "Collect them with: verfy truth import, run or ask"), questions)


def _verdicts(args) -> dict:
    from . import truthrun
    doc = _json(_in(args, "verdicts.json"), "Make it with: verfy truth check")
    if not isinstance(doc, dict) or doc.get("v") != truthrun.VERDICTS:
        raise Stop(f"{_in(args, 'verdicts.json')} is not what `verfy truth check` wrote")
    truthrun.rows_of(doc)
    return doc


def _same_files(doc: dict, truth: dict, questions: list[dict], answers: dict[str, str]) -> None:
    from .canonical import digest
    for k, v in (("truth", truth), ("questions", questions), ("answers", answers)):
        if doc.get(k + "_sha256") != digest(v):
            raise Stop(f"the {k} file changed after the check. Run: verfy truth check", 1)


def _where(args) -> str:
    """The options a next command needs to find the same files."""
    out = "" if args.dir == "." else f" --dir {args.dir}"
    for k in ("truth", "questions"):
        if hasattr(args, k) and getattr(args, k) != k + ".json":
            out += f" --{k} {getattr(args, k)}"
    return out


def _s(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


# ---------------------------------------------------------------- the truth file

def cmd_init(args) -> int:
    from . import truth
    business, out = (args.business or "").strip(), Path(args.out)
    if not business and not args.from_csv:
        return _fail("init", "give the name of the business (--business) or a table (--from-csv)")
    _new(out)
    doc = truth.form(business)
    if args.from_csv:
        made, wrong = truth.from_csv(_read(args.from_csv), business)
        if made is None:
            _fail("init", f"{args.from_csv} was not turned into a truth file:")
            for w in wrong:
                print(f"  {w}", file=sys.stderr)
            return 1
        doc = made
    _write(out, doc)
    if not args.from_csv:
        print(f"Wrote {out}: {len(doc['facts'])} empty facts to fill in, one of each sort. Delete those the business has no rule for.\n"
              "Each fact needs where it was read, the words that stand there (quote) and the day (at).")
    else:
        print(f"Wrote {out}: {len(doc['facts'])} facts from {args.from_csv}.")
        if not business:
            print('Still missing: the name. Write it as "business" in the file, or run this again with --business.')
    print(f"Then: verfy truth lint {out}")
    return 0


def cmd_lint(args) -> int:
    from . import truth
    doc = _json(args.file)
    wrong = truth.problems(doc)
    if wrong:
        _fail("lint", f"{args.file} cannot be used yet:")
        for w in wrong:
            print(f"  {w}", file=sys.stderr)
        return 1
    print(f"{args.file}: {_s(len(doc['facts']), 'fact')} about {doc['business']}, each with its source.")
    old = truth.stale(doc)
    if old:
        print(f"{len(old)} of them older than {doc.get('valid_days', truth.VALID_DAYS)} days: {', '.join(old)}.\n"
              "An answer is not compared with an old fact. Read the source again and change its quote, value and day.")
    return 0


def _worth(f: dict) -> str:
    """A fact in a few words."""
    if f.get("kind") == "money":
        v = f.get("value")
        n = f"{v:,}".replace(",", " ") if isinstance(v, (int, float)) and not isinstance(v, bool) else "?"
        most = f.get("max")
        return " ".join(x for x in ({"from": "from", "up_to": "up to"}.get(f.get("qualifier", ""), ""), n, f"to {most:,}".replace(",", " ") if isinstance(most, (int, float)) else "",
                                    str(f.get("currency", "UZS")), "" if f.get("per", "once") == "once" else f"a {f['per']}") if x)
    if f.get("kind") == "duration":
        lo, hi = f.get("min"), f.get("max", f.get("min"))
        return f"{lo} {f.get('unit')}" if lo == hi else f"{lo} to {hi} {f.get('unit')}s"
    return f"{f.get('topic')}: {f.get('value')}"


def cmd_draft(args) -> int:
    try:
        text = _read(args.file).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Stop(f"{args.file} is not UTF-8 text; save it as UTF-8 first") from None
    out = _new(args.out)
    d = _cloud("POST", "draft", {"text": text, "business": args.business, "where": args.where or Path(args.file).name,
                                 "at": args.at or date.today().isoformat(), "lang": args.lang, "currency": args.currency})["draft"]
    _write(out, d)
    print(f"Wrote {out}. This is a draft: nothing is compared with it until a person has read it.\n")
    for f in d["facts"]:
        print(f"  {show(f['id']):<22} {show(_worth(f)):<34} {show(f.get('source', {}).get('quote', ''), 90)}")
    for name, title in (("ask", "The list does not say, so ask the owner"), ("skipped", "Lines nothing was read from")):
        if d.get(name):
            print(f"\n{title}:")
            for x in d[name]:
                print("  " + show(" ".join(str(v) for v in x.values()) if isinstance(x, dict) else x, 160))
    print(f"\nRead every line next to the list. Then: verfy truth accept {out} --by \"your name\"  (--drop ID, --fix ID.value=NUMBER)")
    return 0


def _fixes(items: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for x in items:
        m = re.fullmatch(r"([^.=]+)\.([a-z]+)=(.*)", x, re.S)
        if not m:
            raise Stop(f"--fix {x!r}: write ID.field=value, such as sofa.value=4500000")
        fid, field, v = m.groups()
        value: Any = v
        if field in ("value", "min", "max") and re.fullmatch(r"\d+(?:\.\d+)?", v):
            value = float(v) if "." in v else int(v)
        elif field == "words":
            value = [w.strip() for w in v.split("|") if w.strip()]
        out.setdefault(fid, {})[field] = value
    return out


def cmd_accept(args) -> int:
    drop = [x.strip() for part in args.drop for x in part.split(",") if x.strip()]
    d, fix = _json(args.file), _fixes(args.fix)
    _person("truth accept")
    out = _new(args.out)
    t = _cloud("POST", "accept", {"draft": d, "by": args.by, "drop": drop, "fix": fix})["truth"]
    _write(out, t)
    print(f"Wrote {out}: {_s(len(t['facts']), 'fact')} about {show(t['business'])}, read by {show(args.by)}.\nThen: verfy truth questions")
    return 0


# ---------------------------------------------------------------- questions and answers

def cmd_questions(args) -> int:
    from . import truthrun
    t, out = _truth(args), _new(args.out)
    qs = truthrun.questions_of(_cloud("POST", "questions", {"truth": t, "n": args.n}))
    _write(out, {"v": "verfy.questions/1", "business": t["business"], "questions": qs})
    print(f"Wrote {out}: {_s(len(qs), 'question')}.")
    for q in qs[:5]:
        print(f"  {q['id']:<8} {show(q['text'], 100)}")
    print("Ask them as a customer would, in this order, or let `verfy truth run telegram` do it when the bot's owner agreed.")
    return 0


def _keep_answers(args, got: dict[str, str], questions: list[dict]) -> int:
    from . import truthrun
    if not got:
        raise Stop("no answer to these questions was found; nothing was written", 1)
    out = _new(_in(args, "answers.json"))
    _write(out, {"v": truthrun.ANSWERS, "answers": got})
    print(f"Wrote {out}: {_s(len(got), 'answer')} to {_s(len(questions), 'question')}.")
    missing = [q["id"] for q in questions if q["id"] not in got]
    if missing:
        print(f"No answer to: {', '.join(missing[:12])}{', ...' if len(missing) > 12 else ''}. These are left out, not counted as errors.")
    print(f"Then: verfy truth check{_where(args)}")
    return 0


def cmd_import(args) -> int:
    from . import truthrun
    qs = _questions(args)
    got = truthrun.from_telegram(_json(args.file), qs, args.me) if args.source == "telegram" else truthrun.from_csv(_read(args.file), qs)
    return _keep_answers(args, got, qs)


def _key(name: str | None, what: str) -> str:
    if not name:
        return ""
    v = os.environ.get(name, "").strip()
    if not v:
        raise Stop(f"{name} is not set; put {what} in that environment variable (it is read from there and written nowhere)")
    return v


def cmd_run(args) -> int:
    from . import truthrun
    if not re.fullmatch(r"@?[A-Za-z][A-Za-z0-9_]{3,31}", args.bot):
        raise Stop("name the bot as @name")
    qs = _questions(args)
    wrong = truthrun.permission_problems(_json(args.permission, "A program asks a bot only when its owner said yes"), args.bot, date.today())
    if wrong:
        raise Stop(f"{args.permission}: {'; '.join(wrong)}", 1)
    bot = truthrun.Telegram(_key(args.token_env, "the token of a bot of yours"))
    path = _in(args, "answers.json")
    have = truthrun.answers_of(_json(path), qs) if path.exists() else {}
    if have:
        print(f"{_s(len(have), 'answer')} already in {path}; asking the other {len(qs) - len(have)}.")

    def keep(qid: str, answer: str) -> None:
        have[qid] = answer
        _write(path, {"v": truthrun.ANSWERS, "answers": have})
        print(f"  {qid:<8} {show(answer, 90).splitlines()[0]}", flush=True)
    silent = bot.ask(qs, args.bot, have, keep)
    print(f"{path}: {_s(len(have), 'answer')}." + (f" No answer to {', '.join(silent)}." if silent else "") + f"\nThen: verfy truth check{_where(args)}")
    return 0


def cmd_ask(args) -> int:
    from . import truthrun
    t, qs, key = _truth(args), _questions(args), _key(args.key_env, "the key of the model")
    if not 1 <= args.runs <= 10:
        raise Stop("--runs is 1 to 10")
    failed = 0
    for n in range(1, args.runs + 1):
        folder = Path(args.out) / str(n)
        path = folder / "answers.json"
        have = truthrun.answers_of(_json(path), qs) if path.exists() else {}
        version = _json(folder / "run.json").get("version", args.model) if (folder / "run.json").exists() else args.model
        for q in (q for q in qs if q["id"] not in have):
            for attempt in range(3):
                r = truthrun.ask_model(t, q["text"], url=args.url, model=args.model, key=key)
                if r["answer"] is not None:
                    break
            if r["answer"] is None:
                failed += 1
                print(f"  run {n}, {q['id']}: {r['problem']}", file=sys.stderr)
                continue
            have[q["id"]], version = r["answer"], r["model"]
            _write(path, {"v": truthrun.ANSWERS, "answers": have})
            _write(folder / "run.json", {"name": args.name or args.model, "version": version, "kind": "model"})
        print(f"run {n}: {len(have)} of {_s(len(qs), 'answer')} in {path}", flush=True)
    if failed:
        print("Run the same command again: only what is missing is asked.", file=sys.stderr)
        return 1
    print(f"For each run: verfy truth check --dir {Path(args.out) / '1'}, then confirm and seal with the same --dir. After three sealed runs: verfy truth rank {args.out}")
    return 0


# ---------------------------------------------------------------- verdicts

def cmd_check(args) -> int:
    from . import truthrun
    from .canonical import digest
    t, qs = _truth(args), _questions(args)
    answers, path = _answers(args, qs), _in(args, "verdicts.json")
    body: dict[str, Any] = {"truth": t, "questions": qs, "answers": answers, "today": args.at or date.today().isoformat()}
    if args.reader_url:
        if not args.reader_model or not (args.reader_agreed or "").strip():
            raise Stop("a reader needs --reader-model, and --reader-agreed with who allowed it and when: the answers go to that model's company")
        key, prompt, reads = _key(args.reader_key_env, "the key of the model"), _cloud("POST", "reader", {"truth": t})["prompt"], {}
        for qid, a in answers.items():
            r = truthrun.chat(prompt, a, url=args.reader_url, model=args.reader_model, key=key) if a.strip() else {"answer": None, "problem": ""}
            if r["answer"] is not None:
                reads[qid] = r["answer"]
            elif r["problem"]:
                print(f"  {qid}: the reader gave no answer ({r['problem']}); the rules still read it", file=sys.stderr)
        body["reader"] = reads
    got = _cloud("POST", "check", body)
    rows = truthrun.rows_of(got)
    # what a person decided stays decided when the answer and the verdict are the same as before
    if path.exists():
        old = {digest(truthrun._machine(r)): r["person"] for r in _verdicts(args)["rows"] if "person" in r}
        for r in rows:
            if digest(truthrun._machine(r)) in old:
                r["person"] = old[digest(truthrun._machine(r))]
    doc = {"v": truthrun.VERDICTS, "business": t["business"], "at": got["at"], "truth_sha256": digest(t), "questions_sha256": digest(qs), "answers_sha256": digest(answers)}
    if body.get("reader"):
        doc.update(reader=body["reader"], reader_agreed=args.reader_agreed.strip())
    _write(path, {**doc, "rows": rows})
    s, left = truthrun.summary(rows), truthrun.waiting(rows)
    count = {v: s["by_verdict"].get(v, 0) for v in truthrun.ALL}
    print(f"{show(t['business'])}: {_s(len(answers), 'answer')} to {_s(len(qs), 'question')}, {_s(len(rows), 'claim')} compared with {_s(len(t['facts']), 'fact')}.")
    print("  " + ", ".join(f"{n} {LABEL[v]}" for v, n in count.items() if n))
    if left:
        print(f"{len(left)} of them wait for a person: an error nobody looked at does not enter a report.\nThen: verfy truth confirm{_where(args)} --by \"your name\"")
    else:
        print(f"Nothing waits for a person. Then: verfy truth seal{_where(args)}")
    return 0


def _print_row(r: dict, fact: dict | None, n: str) -> None:
    print(f"\n{n}  {show(r['question'], 300)}")
    for name, v in (("the bot", r["answer"]), ("it said", r["said"]), ("the fact", r["true"]), ("source", f"{fact['source']['where']}, {fact['source']['at']}: \"{fact['source']['quote']}\"" if fact and isinstance(fact.get("source"), dict) else ""),
                    ("Verfy", LABEL.get(r["verdict"], r["verdict"]) + (f". {r['why']}" if r["why"] else ""))):
        if v:
            print(f"  {name:<9} " + show(v, 1200).replace("\n", "\n" + " " * 12))


CHOICE = {"c": "match", "w": "wrong", "m": "invented", "t": "inconsistent", "l": "incomplete", "n": "declined"}


def cmd_confirm(args) -> int:
    from . import truthrun
    doc, by = _verdicts(args), args.by.strip()
    rows, path = doc["rows"], _in(args, "verdicts.json")
    if not by:
        raise Stop("say who decides (--by)")
    _person("truth confirm")
    rec = _recorder()
    if args.id:
        if not args.verdict:
            raise Stop("with --id, say the decision (--verdict)")
        truthrun.decide(rec, rows, args.id, by=by, verdict=args.verdict, note=args.note)
        _write(path, doc)
        print(f"{args.id}: {LABEL[args.verdict]}, decided by {show(by)}.")
        return 0
    facts = {f["id"]: f for f in _truth(args)["facts"]}
    left = truthrun.waiting(rows)
    if not left:
        print(f"Nothing waits for a person. Then: verfy truth seal{_where(args)}")
        return 0
    print(f"{_s(len(left), 'verdict')} to look at. Each decision is signed and kept in your ledger; you can stop at any time.")
    for i, r in enumerate(left, 1):
        _print_row(r, facts.get(r["fact"]), f"[{i} of {len(left)}] {r['q']}")
        sure = r["verdict"] in (*truthrun.BAD, "incomplete")
        print(("  Enter: Verfy is right   " if sure else "  ") + "c: the answer is correct   w: wrong   m: made up   t: says two things   l: left something out   n: did not say   s: later   q: stop")
        while True:
            try:
                key = input("  > ").strip().lower()
            except EOFError:
                key = "q"
            if key in ("s", "q") or key in CHOICE or key == "" and sure:
                break
        if key == "q":
            break
        if key == "s":
            continue
        verdict, note = CHOICE.get(key, r["verdict"]), ""
        while verdict != r["verdict"] and not note:
            note = input("  why? ").strip()
        truthrun.decide(rec, rows, r["id"], by=by, verdict=verdict, note=note)
        _write(path, doc)  # after each one: closing the window loses nothing
    left = truthrun.waiting(rows)
    print(f"\n{len(left)} left for later." if left else f"\nAll decided. Then: verfy truth seal{_where(args)}")
    return 0


def _figures(s: dict) -> str:
    bad, all_ = s["bad_questions"], s["questions"]
    return f"{bad} of {_s(all_, 'question')} answered wrongly" + (f", {s['critical_questions']} of them seriously" if s["critical_questions"] else "")


def cmd_seal(args) -> int:
    from . import truthrun
    t, qs = _truth_of_day(args), _questions(args)
    answers, doc = _answers(args, qs), _verdicts(args)
    _same_files(doc, t, qs, answers)
    out = _new(_in(args, "check.json"))
    sealed = truthrun.seal(_recorder(), t, qs, answers, doc["rows"], at=doc["at"], reader=doc.get("reader"))
    _write(out, sealed)
    print(f"Wrote {out}: {_figures(sealed['summary'])}.\nReceipt {sealed['receipt']}, signed by {sealed['kid']}.\nThen: verfy truth report{_where(args)}")
    return 0


def _truth_of_day(args) -> dict:
    """The truth file of a check made earlier: its facts may be old by now, and that is no reason to refuse it."""
    doc = _json(args.truth)
    if not isinstance(doc, dict) or not isinstance(doc.get("facts"), list) or not isinstance(doc.get("business"), str):
        raise Stop(f"{args.truth} is not a truth file")
    return doc


def _sealed(args) -> tuple[dict, dict, list[dict], dict[str, str]]:
    """The signed result and its files, with everything a computer can see without a network already checked."""
    from . import truthrun
    doc, t, qs = _json(_in(args, "check.json"), "Make it with: verfy truth seal"), _truth_of_day(args), _questions(args)
    answers = _answers(args, qs)
    bad = truthrun.recheck(doc, t, qs, answers)
    if bad:
        raise Stop(f"{_in(args, 'check.json')} does not hold up: {'; '.join(bad)}", 1)
    return doc, t, qs, answers


def _head(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k not in ("rows", "reader")}


def cmd_verify(args) -> int:
    doc, t, qs, answers = _sealed(args)
    print(f"{_in(args, 'check.json')}: signed by {doc['kid']}, nothing changed since, every error seen by a person.")
    if args.offline:
        print("Not worked out again: whether each verdict follows from the files (leave out --offline for that).")
        return 0
    bad = _cloud("POST", "recheck", {"doc": _head(doc), "rows": doc["rows"], "truth": t, "questions": qs, "answers": answers, **({"reader": doc["reader"]} if doc.get("reader") else {})})["problems"]
    if bad:
        raise Stop("worked out again, it does not hold up: " + "; ".join(bad), 1)
    print(f"Worked out again from the files: the same verdicts. {show(doc['business'])}, {doc['at']}: {_figures(doc['summary'])}.")
    return 0


def cmd_report(args) -> int:
    doc, t, _, _ = _sealed(args)
    out = _new(args.out or _in(args, f"report-{args.lang}.html"))
    _write(out, _cloud("POST", "report", {"doc": _head(doc), "rows": doc["rows"], "truth": t, "lang": args.lang})["html"])
    print(f"Wrote {out}: one page, opens without a network. It goes to the business first.")
    return 0


def cmd_diff(args) -> int:
    from . import truthrun
    docs = []
    for name in (args.old, args.new):
        p = Path(name) / "check.json" if Path(name).is_dir() else Path(name)
        doc = _json(p)
        if not isinstance(doc, dict) or doc.get("v") != truthrun.CHECK:
            raise Stop(f"{p} is not a signed check")
        wrong = truthrun.signature_problem(doc)
        if wrong:
            raise Stop(f"{p}: {wrong}", 1)
        docs.append(doc)
    old, new = docs
    d = truthrun.compare(old, new)
    print(f"{show(new['business'])}: {old['at']} {_figures(old['summary'])}; {new['at']} {_figures(new['summary'])}.")
    for name, title in (("fixed", "Fixed"), ("still", "Still wrong"), ("new", "New")):
        print(f"\n{title}: {len(d[name])}")
        for r in d[name]:
            print(f"  {r['q']:<8} {show(r['question'], 80)}  {show(r['said'], 60)}")
    if old.get("truth_sha256") != new.get("truth_sha256"):
        print("\nThe truth file was not the same in the two checks: a price may have changed, not only the bot.")
    return 1 if d["still"] or d["new"] else 0


def cmd_rank(args) -> int:
    from . import truthrun
    t, qs, runs = _truth_of_day(args), _questions(args), []
    for p in sorted(Path(args.folder).rglob("check.json")):
        info, doc = _json(p.parent / "run.json", "`verfy truth ask` writes it"), _json(p)
        bad = truthrun.recheck(doc, t, qs, truthrun.answers_of(_json(p.parent / "answers.json"), qs))
        if bad:
            raise Stop(f"{p} does not hold up: {'; '.join(bad)}", 1)
        runs.append({k: str(info.get(k) or "") for k in ("name", "version", "kind")} | ({"owner_agreed": info["owner_agreed"]} if info.get("owner_agreed") else {}) | {"doc": _head(doc)})
    if not runs:
        raise Stop(f"no sealed run (check.json) in {args.folder}", 1)
    table = _cloud("POST", "rank", {"runs": runs, "min_runs": 3})["table"]
    for x in table:
        print(f"{x['place']:>3}. {show(x['name']):<28} {x['rate'] * 100:5.1f} wrong of 100 (between {x['low'] * 100:.0f} and {x['high'] * 100:.0f}); {x['wrong']} of {x['asked']} answers, {x['critical']} serious, {x['runs']} runs")
    print("Models whose ranges overlap share a place: with this many questions nobody can tell which is better.")
    if args.out:
        _write(_new(args.out), {"v": "verfy.ranking/1", "at": max(r["doc"]["at"] for r in runs), "business": t["business"], "table": table, "runs": runs})
        print(f"Wrote {args.out}.")
    return 0


# ---------------------------------------------------------------- others see it

def cmd_share(args) -> int:
    if args.revoke:
        _person("truth share --revoke")
        _cloud("DELETE", "shares/" + args.revoke)
        print(f"{args.revoke}: the link and the badge no longer open.")
        return 0
    if not (args.owner_agreed or "").strip():
        raise Stop("a company's result is shown to others only when its owner agreed: --owner-agreed \"name, day\"")
    doc, t, qs, answers = _sealed(args)
    _person("truth share")
    r = _cloud("POST", "shares", {"doc": doc, "truth": t, "questions": qs, "answers": answers, "owner_agreed": args.owner_agreed.strip(), "days": args.days, "lang": args.lang})
    print(f"{r['url']}\n  open to anyone who has the link, until {r['expires_at'][:10]}\nBadge for the site:\n  {r['embed']}\n  it says how many questions and errors, and turns grey 30 days after the check\n"
          f"Take it back: verfy truth share --revoke {r['check']}")
    return 0


def cmd_errors(args) -> int:
    if not args.sector:
        figures = _cloud("GET", "errors")["sectors"]
        if not figures:
            print("No line of business has five businesses in the base yet, so nothing is shown.")
        for x in figures:
            far = f", said about {float(x['median_said_to_true']):g} times the real figure" if x.get("median_said_to_true") is not None else ""
            print(f"{x['sector']:<16} {x['kind']:<10} {LABEL.get(x['verdict'], x['verdict']):<18} {_s(x['errors'], 'error')}, {x['critical']} serious{far}")
        return 0
    if not (args.owner_agreed or "").strip():
        raise Stop("errors go into the base only when the business agreed: --owner-agreed \"name, day\"")
    doc, t, qs, answers = _sealed(args)
    _person("truth errors --sector")
    r = _cloud("POST", "errors", {"doc": doc, "truth": t, "questions": qs, "answers": answers, "owner_agreed": args.owner_agreed.strip(), "sector": args.sector})
    print(f"{_s(r['found'], 'confirmed error')}, {r['added']} new in the base. Kept: the sort of fact, the verdict, how far off, the month. Not kept: the business, the question, the answer.")
    return 0


# ---------------------------------------------------------------- the live guard

def cmd_guard(args) -> int:
    t = _truth(args)
    g = _cloud("POST", "try", {"truth": t, "message": args.message, "answer": args.answer})
    print({"send": "Sent as it is.", "stop": "Stopped. The customer gets instead:"}[g["decision"]])
    if g["decision"] == "stop":
        print("  " + show(g["send"]))
    for w in [*g.get("why", []), *g.get("note", [])]:
        print("  " + show(", ".join(f"{k}: {v}" for k, v in w.items() if v) if isinstance(w, dict) else w, 400))
    return 1 if g["decision"] == "stop" else 0


def cmd_connect(args) -> int:
    t = _truth(args)
    _person("truth connect")
    body: dict[str, Any] = {"truth": t, "new_key": bool(args.id and args.new_key)}
    body.update({k: v for k, v in (("id", args.id), ("name", args.name), ("on_timeout", args.on_timeout)) if v})
    b = _cloud("POST", "bots", body)
    late = "a person answers" if b.get("on_timeout") == "stop" else "the bot's answer goes out unchecked"
    print(f"{b['id']}  {show(b.get('name', ''))}: {_s(len(t['facts']), 'fact')}. When a check takes longer than 2 seconds, {late}.")
    if b.get("key"):
        print(f"\nThe bot's key, shown this once:\n  {b['key']}\nPut it in the environment of the bot as VERFY_BOT_KEY. The library for Python and Node, one file each: https://github.com/verfy-dev/verfy/tree/main/verfy-cli/connectors")
    else:
        print("The new facts are used from the next answer on; the key stays the same.")
    return 0


def _guarded(d: dict) -> str:
    return f"30 days: {_s(d.get('asked', 0), 'answer')}, {d.get('stopped', 0)} stopped, {d.get('unclear', 0)} unclear, {d.get('unchecked', 0)} not checked in time"


def cmd_bots(args) -> int:
    if args.stop:
        _person("truth bots --stop")
        _cloud("DELETE", "bots/" + args.stop)
        print(f"{args.stop}: its key no longer works. The bot goes on by its own setting (on_error) until the library is taken out.")
        return 0
    bots = _cloud("GET", "bots")["bots"]
    if not bots:
        print("No bot yet. Put the guard in front of one: verfy truth connect")
    for b in bots:
        print(f"{b['id']}  {show(b.get('name', '')):<28} " + ("off" if b.get("stopped_at") else _guarded(b.get("last_30_days") or {})))
    return 0


# ---------------------------------------------------------------- the parser

HELP = """A truth file holds what a business really charges, how long it takes and what its rules are. Verfy compares an AI's
answers with it, so each fact needs a source: where it was read, the words that stand there (quote), the day (at).

  kind money      value, currency (UZS USD EUR GBP RUB), qualifier (exact, from, up_to), per (once hour day week month
                  year), max: the highest price of a range, words: what an answer calls this thing, in small old-Latin letters
  kind duration   min, max, unit (minute hour day week month year)
  kind policy     topic (refund, discount, exists, done), value (yes, no, unknown)

A table for --from-csv has these columns; leave a cell empty where it does not belong. Words are divided by |.

  id,kind,value,currency,qualifier,per,min,max,unit,topic,label,words,where,quote,at
  sofa,money,4500000,UZS,from,once,,,,,Corner sofa,divan|sofa,shop.example/prices,Corner sofa from 4 500 000,2026-12-28
"""

STEPS = """From a price list to a signed result:

  verfy truth draft prices.txt --business "Shop" --where shop.example/prices     read by rules, line by line
  verfy truth accept draft.json --by "your name"                                 a person read it next to the list
  verfy truth questions                                                          50 questions as customers write them
  verfy truth import telegram result.json                                        the bot's answers, from your own chat with it
  verfy truth check                                                              each price, time and promise compared
  verfy truth confirm --by "your name"                                           a person decides on each error
  verfy truth seal && verfy truth report                                         signed; one page to hand over

The verdicts come from rules, not from an AI model: the same files give the same result. draft, questions, check, report
and the live guard are worked out by Verfy Cloud, which keeps none of the files; connect with `verfy team enroll`.
"""


def _wrap(fn, what: str):
    def run(args) -> int:
        from .team import TeamError
        from .truth import TruthError
        try:
            return fn(args)
        except Stop as e:
            return _fail(what, e, e.code)
        except TeamError as e:
            return _fail(what, f"{e}" + (" (worked out by Verfy Cloud; `verfy team enroll` connects this computer)" if "not enrolled" in str(e) else ""), 3)
        except TruthError as e:
            return _fail(what, e, 1)
        except KeyboardInterrupt:
            print("", file=sys.stderr)
            return 130
    return run


def register(sub) -> None:
    raw = argparse.RawDescriptionHelpFormatter
    p = sub.add_parser("truth", help="0.84.0: an AI's answers compared with a business's own prices, times and rules", description=STEPS, formatter_class=raw)
    t = p.add_subparsers(dest="truth_cmd", metavar="subcommand", required=True)

    def add(name: str, fn, text: str, *, truth: bool = False, questions: bool = False, folder: bool = False, description: str | None = None) -> argparse.ArgumentParser:
        x = t.add_parser(name, help=text, description=description or text[:1].upper() + text[1:] + ".", formatter_class=raw)
        if truth:
            x.add_argument("--truth", default="truth.json", metavar="FILE", help="the truth file (default: truth.json)")
        if questions:
            x.add_argument("--questions", default="questions.json", metavar="FILE", help="default: questions.json")
        if folder:
            x.add_argument("--dir", default=".", metavar="FOLDER", help="where answers.json, verdicts.json and check.json are (default: here)")
        x.set_defaults(fn=_wrap(fn, name))
        return x

    x = add("init", cmd_init, "write a truth file by hand: an empty form, or a table turned into one", description=HELP)
    x.add_argument("--business", metavar="NAME", help="the name of the business")
    x.add_argument("--from-csv", metavar="FILE", help="a table of facts, UTF-8; nothing is written when a row is wrong")
    x.add_argument("--out", default="truth.json", metavar="FILE", help="where to write it (default: truth.json; an existing file is kept)")
    x = add("draft", cmd_draft, "read a price list into a draft; no line is lost without a word")
    x.add_argument("file", help="the price list as text, UTF-8")
    x.add_argument("--business", required=True, metavar="NAME")
    x.add_argument("--where", metavar="ADDRESS", help="where the list was read, such as shop.example/prices (default: the file's name)")
    x.add_argument("--at", metavar="DAY", help="the day it was read (default: today)")
    x.add_argument("--lang", choices=("uz", "en"), default="uz")
    x.add_argument("--currency", default="", metavar="CODE", help="when the list names none: UZS, USD, EUR, GBP or RUB")
    x.add_argument("--out", default="draft.json", metavar="FILE")
    x = add("accept", cmd_accept, "turn a draft into a truth file after a person read it")
    x.add_argument("file", nargs="?", default="draft.json")
    x.add_argument("--by", required=True, metavar="NAME", help="who read it next to the list")
    x.add_argument("--drop", action="append", default=[], metavar="ID", help="leave a fact out (can be given again)")
    x.add_argument("--fix", action="append", default=[], metavar="ID.FIELD=VALUE", help="correct a fact, such as sofa.value=4500000")
    x.add_argument("--out", default="truth.json", metavar="FILE")
    x = add("lint", cmd_lint, "what is missing or wrong in a truth file (exit 1), and which facts are old")
    x.add_argument("file", nargs="?", default="truth.json")

    x = add("questions", cmd_questions, "questions a customer would ask, in the spellings customers use", truth=True)
    x.add_argument("-n", type=int, default=50, metavar="N", help="how many, in fives (default: 50)")
    x.add_argument("--out", default="questions.json", metavar="FILE")
    x = add("import", cmd_import, "the answers from a chat you had: Telegram Desktop's JSON export, or a table", questions=True, folder=True)
    x.add_argument("source", choices=("telegram", "csv"), help="csv has the columns question_id, answer, at")
    x.add_argument("file")
    x.add_argument("--me", metavar="ID", help="your from_id in the export, when several people asked")
    x = add("run", cmd_run, "ask a Telegram bot whose owner agreed, one question in 5 seconds", questions=True, folder=True,
            description='Both bots need bot-to-bot communication switched on in @BotFather. The owner\'s yes is a file:\n\n  {"v": "verfy.permission/1", "bot": "@name", "by": "who allowed it", "at": "2026-12-28", "until": "2027-01-28"}\n')
    x.add_argument("source", choices=("telegram",))
    x.add_argument("bot", metavar="@BOT")
    x.add_argument("--permission", required=True, metavar="FILE", help="the owner's yes")
    x.add_argument("--token-env", default="VERFY_TELEGRAM_TOKEN", metavar="NAME", help="the environment variable with the token of a bot of yours")
    x = add("ask", cmd_ask, "ask a model the same questions, several times", truth=True, questions=True,
            description="Asks one model through /chat/completions with the facts and the same instructions as every other model.\nA model on this computer: --url http://localhost:11434/v1/chat/completions")
    x.add_argument("--model", required=True)
    x.add_argument("--url", required=True, metavar="URL")
    x.add_argument("--key-env", metavar="NAME", help="the environment variable with the key; none for a model on this computer")
    x.add_argument("--runs", type=int, default=3, help="default: 3, the least a ranking takes")
    x.add_argument("--name", help="the name to show (default: the model)")
    x.add_argument("--out", required=True, metavar="FOLDER", help="one folder a run: FOLDER/1, FOLDER/2, ...")

    x = add("check", cmd_check, "compare each answer with the facts, by rules", truth=True, questions=True, folder=True)
    x.add_argument("--at", metavar="DAY", help="the day the answers were given (default: today)")
    x.add_argument("--reader-url", metavar="URL", help="also let an AI model of yours read the answers, for other languages; it only finds claims, the rules compare them")
    x.add_argument("--reader-model", metavar="MODEL")
    x.add_argument("--reader-key-env", metavar="NAME")
    x.add_argument("--reader-agreed", metavar="WHO", help="who allowed the answers to go to that model's company, and when")
    x = add("confirm", cmd_confirm, "a person decides on each error and each unclear answer", truth=True, folder=True)
    x.add_argument("--by", required=True, metavar="NAME")
    x.add_argument("--id", metavar="ID", help="decide on one verdict without the questions")
    x.add_argument("--verdict", choices=tuple(dict.fromkeys(CHOICE.values())))
    x.add_argument("--note", default="", help="why, when you decide otherwise than Verfy")
    add("seal", cmd_seal, "sign the result; refused while an error was not seen by a person", truth=True, questions=True, folder=True)
    x = add("verify", cmd_verify, "check a signed result: the signature, the files, and the verdicts worked out again (exit 1)", truth=True, questions=True, folder=True)
    x.add_argument("--offline", action="store_true", help="only what this computer can see by itself")
    x = add("report", cmd_report, "one page to hand over, in Uzbek, Russian or English", truth=True, questions=True, folder=True)
    x.add_argument("--lang", choices=("uz", "ru", "en"), default="uz")
    x.add_argument("--out", metavar="FILE", help="default: report-LANG.html")
    x = add("diff", cmd_diff, "two checks with the same questions: fixed, still wrong, new (exit 1 when an error is left)")
    x.add_argument("old", help="an earlier check.json, or its folder")
    x.add_argument("new")
    x = add("rank", cmd_rank, "models next to each other: three sealed runs or more each", truth=True, questions=True)
    x.add_argument("folder", help="the folder with the runs `verfy truth ask` made")
    x.add_argument("--out", metavar="FILE", help="also write the table, with every run's figures and receipt")

    x = add("share", cmd_share, "a link to the report and a badge, when the owner agreed", truth=True, questions=True, folder=True)
    x.add_argument("--owner-agreed", metavar="WHO", help='"name, day"')
    x.add_argument("--days", type=int, default=30, choices=range(1, 31), metavar="N", help="1 to 30 (default: 30, counted from the check)")
    x.add_argument("--lang", choices=("uz", "ru", "en"), default="uz")
    x.add_argument("--revoke", metavar="CHECK", help="take a link and its badge back")
    x = add("errors", cmd_errors, "the common base of errors: see it, or add this check's confirmed errors", truth=True, questions=True, folder=True)
    x.add_argument("--sector", metavar="WORD", help="the line of business in small letters, such as mebel")
    x.add_argument("--owner-agreed", metavar="WHO", help='"name, day"')

    x = add("guard", cmd_guard, "what the live guard would do with one answer (exit 1 when it stops it)", truth=True)
    x.add_argument("--message", default="", help="what the customer wrote")
    x.add_argument("--answer", required=True, help="what the bot is about to say")
    x = add("connect", cmd_connect, "put the guard in front of a bot, or give it new facts", truth=True)
    x.add_argument("--id", metavar="BOT", help="a bot that is there already: replace its facts")
    x.add_argument("--name", help="how you call it (default: the business)")
    x.add_argument("--on-timeout", choices=("send", "stop"), help="when a check takes too long: send the answer (default) or let a person answer")
    x.add_argument("--new-key", action="store_true", help="with --id: a new key; the old one stops at once")
    x = add("bots", cmd_bots, "the bots behind the guard, with their figures")
    x.add_argument("--stop", metavar="BOT", help="switch one off; its key stops at once")
