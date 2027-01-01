"""Build the source package and the wheel into FOLDER (python scripts/build_dist.py dist), with the hook clients that are
in verfy-cli/src/verfy/native in the wheel only (0.85.0): a source package holds sources. Each client must be there."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "verfy-cli"
NATIVE = CLI / "src" / "verfy" / "native"
CLIENTS = ("verfy-hook-linux-arm64", "verfy-hook-linux-x64", "verfy-hook-macos", "verfy-hook-windows-x64.exe")


def build(what: str, out: Path) -> None:
    subprocess.run([sys.executable, "-m", "build", "--no-isolation", what, str(CLI), "--outdir", str(out)], check=True)


def main() -> int:
    out = Path(sys.argv[1]).resolve()
    missing = [c for c in CLIENTS if not (NATIVE / c).is_file()]
    if missing:
        print("::error::not in verfy-cli/src/verfy/native: " + ", ".join(missing))
        return 1
    aside = CLI / "native-aside"
    shutil.move(NATIVE, aside)
    try:
        build("--sdist", out)
    finally:
        shutil.move(aside, NATIVE)
    for c in CLIENTS:
        (NATIVE / c).chmod(0o755)
    build("--wheel", out)
    with zipfile.ZipFile(next(out.glob("verfy-*.whl"))) as z:
        inside = sorted(Path(n).name for n in z.namelist() if n.startswith("verfy/native/"))
    with tarfile.open(next(out.glob("verfy-*.tar.gz"))) as t:
        leaked = [n for n in t.getnames() if "/native/" in n]
    if inside != sorted(CLIENTS) or leaked:
        print(f"::error::the wheel holds {inside}; the source package holds {leaked}")
        return 1
    print("the wheel holds " + ", ".join(inside))
    return 0


if __name__ == "__main__":
    sys.exit(main())
