"""Work an error history out again, on any computer with Python 3.10 or newer: nothing to install, no internet, no Verfy.

    python recompute.py FOLDER

FOLDER is what ``verfy history --export FOLDER`` wrote: ``payments.jsonl`` (one line per payment) and ``summary.json``
(what Verfy worked out). Every figure of the summary is made again from the lines, and the two are compared. Read this
file first if you like: it is the whole calculation.

    error_rate_upper95   the one-sided Clopper-Pearson bound: with 95 % confidence the true error rate is below it.
                         100 payments without a mistake do not mean "no mistakes", they mean "below 3 %".
    fee_floor            the least price of a promise about these mistakes, as a part of the money paid out:
                         error_rate_upper95 * per_event_max / average payment
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

#: a line about these is no payment that was judged: no money moved, or Verfy did not see it being made
NOT_COUNTED = ("no_receipt", "no_money", "not_executed")


def upper_bound(errors: int, n: int, confidence: float = 0.95) -> float:
    if n <= 0 or errors >= n:
        return 1.0

    def at_most(p: float) -> float:
        """P(X <= errors) for n payments with error rate p, summed in logarithms."""
        log = n * math.log1p(-p)
        logs = [log]
        for k in range(1, errors + 1):
            log += math.log((n - k + 1) / k) + math.log(p) - math.log1p(-p)
            logs.append(log)
        top = max(logs)
        return math.exp(top) * math.fsum(math.exp(x - top) for x in logs)

    lo, hi = max(errors / n, 1e-15), 1 - 1e-12
    for _ in range(200):
        mid = (lo + hi) / 2
        if at_most(mid) > 1 - confidence:
            lo = mid
        else:
            hi = mid
    return hi


def recompute(rows: list[dict], per_event_max: int | None = None) -> dict:
    """Every figure of a history, from its rows: ``kind``, ``paid``, ``loss``, ``owed``, and ``maybe`` where something is
    not known. Amounts are whole numbers of the currency's smallest unit."""
    paid = [r for r in rows if r["paid"] > 0 and r["kind"] not in NOT_COUNTED]
    bad = [r for r in paid if r["loss"] > 0]
    losses = sorted(r["loss"] for r in bad)
    n, total, lost = len(paid), sum(r["paid"] for r in paid), sum(losses)
    average = total / n if n else 0
    # the middle rounds up, as in JavaScript's Math.round
    limit = per_event_max if per_event_max else max(1, math.floor(average * 2 + 0.5))
    upper = upper_bound(len(bad), n)
    kinds: dict[str, dict] = {}
    for r in bad:
        k = kinds.setdefault(r["kind"], {"count": 0, "loss": 0})
        k["count"] += 1
        k["loss"] += r["loss"]
    maybe = [r for r in paid if r.get("maybe")]
    return {
        "payments": n, "paid": total, "average": average, "errors": len(bad), "error_rate": len(bad) / n if n else None, "error_rate_upper95": upper,
        "lost": lost, "loss_ratio": lost / total if total else None, "largest": losses[-1] if losses else 0,
        "median": losses[len(losses) // 2] if losses else 0, "kinds": kinds,
        "under_refunds": sum(r["kind"] in ("under_refund", "under_payment") for r in paid), "owed_to_customers": sum(r["owed"] for r in paid),
        "without_receipt": sum(r["kind"] == "no_receipt" for r in rows), "recovered": sum(bool(r.get("recovered")) for r in rows),
        "to_check": len(maybe), "to_check_loss": sum(r["maybe"] for r in maybe), "per_event_max": limit,
        "fee_floor": min(1.0, upper * limit / average) if average else 1.0,
    }


def differences(summary: dict, again: dict) -> list[str]:
    """The figures that do not come out the same. Fractions may differ in the ninth digit, whole numbers not at all."""
    out = []
    for name, mine in again.items():
        theirs = summary.get(name)
        same = (isinstance(theirs, (int, float)) and math.isclose(theirs, mine, rel_tol=1e-9, abs_tol=1e-15)) if isinstance(mine, float) else theirs == mine
        if not same:
            out.append(f"{name}: the summary says {theirs!r}, the payments say {mine!r}")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    folder = Path(argv[0])
    lines = [json.loads(ln) for ln in (folder / "payments.jsonl").read_text("utf-8").splitlines() if ln.strip()]
    summaries = json.loads((folder / "summary.json").read_text("utf-8"))["histories"]
    code = 0
    for currency, summary in sorted(summaries.items()):
        again = recompute([ln for ln in lines if ln["currency"] == currency], summary.get("per_event_max"))
        bad = differences(summary, again)
        print(f"{currency.upper()}: {again['payments']} payments, {again['errors']} wrong, error rate below {again['error_rate_upper95'] * 100:.3f} % (95 %), "
              f"lost {again['lost']} of {again['paid']} (smallest unit), fee floor {again['fee_floor'] * 100:.3f} %")
        for b in bad:
            print("  DIFFERS  " + b)
        print("  every figure comes out the same" if not bad else f"  {len(bad)} figure(s) differ")
        code = code or bool(bad)
    if {ln["currency"] for ln in lines} - set(summaries):
        print("  DIFFERS  there are payments in a currency that has no summary")
        code = 1
    return int(code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
