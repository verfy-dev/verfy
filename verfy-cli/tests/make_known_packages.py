"""Writes src/verfy/data/known_packages.json: the most downloaded npm and PyPI packages, for lookalike.py (0.49.0).

Sources, both public and both ranked by downloads:
* PyPI: hugovk/top-pypi-packages (https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json), 30 days;
* npm: wooorm/npm-high-impact (https://cdn.jsdelivr.net/npm/npm-high-impact@1/lib/top.js), scoped names left out
  (a scope is owned, so a look-alike scope is a different problem).

Run from verfy-cli: python tests/make_known_packages.py PYPI_JSON NPM_TOP_JS
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src" / "verfy" / "data" / "known_packages.json"
KEEP = 5000


def pypi_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def main() -> None:
    pypi_src, npm_src = sys.argv[1], sys.argv[2]
    pypi = json.loads(Path(pypi_src).read_text("utf-8"))
    pypi_names = list(dict.fromkeys(pypi_norm(r["project"]) for r in pypi["rows"]))[:KEEP]
    npm_names = [m for m in re.findall(r"'([^']+)'", Path(npm_src).read_text("utf-8")) if not m.startswith("@")]
    npm_names = list(dict.fromkeys(n.lower() for n in npm_names))[:KEEP]
    data = {"note": "Most downloaded packages, ranked; written by tests/make_known_packages.py. The first `targets` names of "
                    "each list are the ones a look-alike is measured against; all of them count as known.",
            "pypi_updated": pypi.get("last_update", ""), "targets": 1000, "npm": npm_names, "pypi": pypi_names}
    OUT.write_bytes((json.dumps(data, separators=(",", ":")) + "\n").encode("utf-8"))
    print(f"wrote {len(npm_names)} npm and {len(pypi_names)} PyPI names to {OUT}")


if __name__ == "__main__":
    main()
