"""Every place a Verfy release is published says the same version (0.55.0).

    python scripts/release_consistency.py            # the version in pyproject.toml
    python scripts/release_consistency.py 0.55.0     # or the one named

Checks, over HTTPS with no token: PyPI's newest release, the newest GitHub release of verfy-dev/verfy (cli-vX.Y.Z),
the newest release of verfy-dev/verfy-releases (the installers and standalone builds), the version the GitHub Action's
``v1`` tag installs, and verfy.dev (the version on the home page and the changelog's newest entry). Exits 1 and names
each place that differs. CI runs it every day and after each release.
"""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from pathlib import Path

UA = {"User-Agent": "verfy-release-consistency", "Accept": "application/vnd.github+json"}


def get(url: str, raw: bool = False) -> object:
    import os
    headers = dict(UA)
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):  # only GitHub's API gets the token: no rate limit of 60 an hour
        headers["Authorization"] = f"Bearer {token}"
    last: Exception | None = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:  # noqa: S310 - fixed https URLs
                body = r.read().decode("utf-8")
            return body if raw else json.loads(body)
        except Exception as e:  # noqa: BLE001 - retried, then reported
            last = e
            time.sleep(3)
    raise RuntimeError(f"{url}: {last}")


def section(version: str) -> str:
    """This version's section of CHANGELOG.md, without its heading."""
    text = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text("utf-8")
    m = re.search(rf"^## {re.escape(version)} .*?$(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else ""


def _plain(text: str) -> str:
    import html
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text)).replace("`", "").replace("*", "")).strip()


def versions(want: str | None = None) -> dict[str, str]:
    out: dict[str, str] = {}

    def put(name: str, fn) -> None:
        try:
            out[name] = fn()
        except Exception as e:  # noqa: BLE001
            out[name] = f"unreadable ({e})"

    put("PyPI", lambda: get("https://pypi.org/pypi/verfy/json")["info"]["version"])
    put("GitHub release (verfy)", lambda: get("https://api.github.com/repos/verfy-dev/verfy/releases/latest")["tag_name"].removeprefix("cli-v"))
    put("installers and builds (verfy-releases)", lambda: get("https://api.github.com/repos/verfy-dev/verfy-releases/releases/latest")["tag_name"].removeprefix("v"))

    def action() -> str:
        ref = get("https://api.github.com/repos/verfy-dev/verfy-action/git/ref/tags/v1")["object"]
        msg = get(ref["url"])["message"] if ref["type"] == "tag" else ""
        m = re.search(r"verfy (\d+\.\d+\.\d+)", msg)
        if not m:
            raise ValueError("the v1 tag does not say which verfy it installs")
        return m.group(1)
    put("GitHub Action v1", action)

    def home() -> str:
        m = re.search(r'softwareVersion"\s*:\s*"(\d+\.\d+\.\d+)"', get("https://verfy.dev/", raw=True))
        if not m:
            raise ValueError("no softwareVersion on the home page")
        return m.group(1)
    put("verfy.dev home page", home)

    def changelog() -> str:
        page = get("https://verfy.dev/changelog", raw=True)
        m = re.search(r"(\d+\.\d+\.\d+)", re.sub(r"<[^>]+>", " ", page.split("<main", 1)[-1]))
        if not m:
            raise ValueError("no version on the changelog page")
        return m.group(1)
    put("verfy.dev changelog (newest entry)", changelog)

    def every_release() -> str:
        """Each of PyPI's last ten versions has its GitHub release (a release job can fail after PyPI took the files)."""
        versions = sorted((v for v, files in get("https://pypi.org/pypi/verfy/json")["releases"].items() if files and re.fullmatch(r"\d+\.\d+\.\d+", v)),
                          key=lambda v: tuple(int(x) for x in v.split(".")))[-10:]
        # one small request per version: the list of 40 releases with their notes is about 750 KB, and a connection that
        # drops part of it made this check fail on a release that was fine (0.67.0)
        missing = []
        for v in versions:
            try:
                get(f"https://api.github.com/repos/verfy-dev/verfy/releases/tags/cli-v{v}")
            except RuntimeError:
                missing.append(v)
        if missing:
            raise ValueError("no GitHub release for " + ", ".join(missing))
        return versions[-1]
    put("GitHub releases for the last ten versions", every_release)

    # 0.64.0: the words, not only the number: the release notes and the site's changelog carry this version's section
    sec = section(want) if want else ""
    titles = [_plain(t) for t in re.findall(r"\*\*(.+?)\*\*", sec)][:3]

    def notes() -> str:
        body = _plain(get(f"https://api.github.com/repos/verfy-dev/verfy/releases/tags/cli-v{want}")["body"] or "")
        missing = [t for t in titles if t not in body]
        if not titles or missing:
            raise ValueError("the release notes do not have " + (", ".join(missing) or "a CHANGELOG section"))
        return want
    def site_text() -> str:
        page = _plain(get("https://verfy.dev/changelog", raw=True))
        missing = [t for t in titles if t not in page]
        if not titles or missing:
            raise ValueError("the changelog page does not have " + (", ".join(missing) or "a CHANGELOG section"))
        return want
    def releases_changelog() -> str:
        """0.67.0: the changelog in the installers' repository, the one people read first, had stopped at 0.32.0."""
        text = get("https://raw.githubusercontent.com/verfy-dev/verfy-releases/main/CHANGELOG.md", raw=True)
        m = re.search(r"^## (\d+\.\d+\.\d+) ", text, re.M)
        if not m:
            raise ValueError("no version in verfy-releases/CHANGELOG.md")
        return m.group(1)
    put("verfy-releases CHANGELOG.md (newest entry)", releases_changelog)

    if want:
        put("GitHub release notes = CHANGELOG.md", notes)
        put("verfy.dev changelog = CHANGELOG.md", site_text)
    return out


def main(argv: list[str]) -> int:
    want = argv[1] if len(argv) > 1 else re.search(r'^version = "([^"]+)"', (Path(__file__).resolve().parents[1] / "verfy-cli" / "pyproject.toml").read_text("utf-8"), re.M).group(1)
    found = versions(want)
    bad = {k: v for k, v in found.items() if v != want}
    for k, v in found.items():
        print(f"{'ok ' if v == want else 'BAD'}  {k:40} {v}")
    if bad:
        print(f"\n{len(bad)} place(s) do not say {want}.", file=sys.stderr)
        return 1
    print(f"\nEvery place says {want}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
