"""Commands added in 0.84.0: the facts an AI's answers are compared with.

    verfy truth init    a truth file: an empty form, or a table (CSV) turned into one
    verfy truth lint    what is missing or wrong in it, and which facts are old
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _fail(what: str, e: object, code: int = 2) -> int:
    print(f"verfy truth {what}: {e}", file=sys.stderr)
    return code


def cmd_init(args) -> int:
    from . import truth
    from .fileio import atomic_write
    business, out = (args.business or "").strip(), Path(args.out)
    if not business and not args.from_csv:
        return _fail("init", "give the name of the business (--business) or a table (--from-csv)")
    if out.exists():
        return _fail("init", f"{out} exists; give another name with --out, or move it away first", 1)
    doc = truth.form(business)
    if args.from_csv:
        try:
            data = Path(args.from_csv).read_bytes()
        except OSError as e:
            return _fail("init", f"{args.from_csv} cannot be read: {e.strerror}")
        made, wrong = truth.from_csv(data, business)
        if made is None:
            _fail("init", f"{args.from_csv} was not turned into a truth file:")
            for w in wrong:
                print(f"  {w}", file=sys.stderr)
            return 1
        doc = made
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(out, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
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
    try:
        doc = json.loads(Path(args.file).read_text("utf-8"))
    except OSError as e:
        return _fail("lint", f"{args.file} cannot be read: {e.strerror}")
    except (ValueError, RecursionError) as e:
        return _fail("lint", f"{args.file} is not JSON: {e}")
    wrong = truth.problems(doc)
    if wrong:
        _fail("lint", f"{args.file} cannot be used yet:")
        for w in wrong:
            print(f"  {w}", file=sys.stderr)
        return 1
    n = len(doc["facts"])
    print(f"{args.file}: {n} fact{'' if n == 1 else 's'} about {doc['business']}, each with its source.")
    old = truth.stale(doc)
    if old:
        print(f"{len(old)} of them older than {doc.get('valid_days', truth.VALID_DAYS)} days: {', '.join(old)}.\n"
              "An answer is not compared with an old fact. Read the source again and change its quote, value and day.")
    return 0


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


def register(sub) -> None:
    p = sub.add_parser("truth", help="0.84.0: the prices, times and rules an AI's answers are compared with: make the file, check it",
                       description=HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    t = p.add_subparsers(dest="truth_cmd", metavar="subcommand", required=True)
    x = t.add_parser("init", help="write a truth file: an empty form, or a table turned into one", description=HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    x.add_argument("--business", metavar="NAME", help="the name of the business")
    x.add_argument("--from-csv", metavar="FILE", help="a table of facts, UTF-8; nothing is written when a row is wrong")
    x.add_argument("--out", default="truth.json", metavar="FILE", help="where to write it (default: truth.json; an existing file is kept)")
    x.set_defaults(fn=cmd_init)
    x = t.add_parser("lint", help="what is missing or wrong in a truth file (exit 1), and which facts are old")
    x.add_argument("file", nargs="?", default="truth.json")
    x.set_defaults(fn=cmd_lint)
