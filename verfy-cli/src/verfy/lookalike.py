"""Package installs: names one letter away from a popular package, and global installs (0.49.0).

Typosquatting copies the name of a popular package with one letter changed (``requestz`` for ``requests``,
``lodahs`` for ``lodash``) and waits for someone, or some agent, to mistype it. An agent types package names from
memory and from text it read, so a look-alike name is easy to plant in a README or an issue.

``installs(cmd)`` finds the packages a shell command installs: ``npm``/``pnpm``/``yarn``/``bun`` ``install``/``add``,
``pip``/``pip3``/``python -m pip``/``uv pip`` ``install``, ``uv add``, ``poetry add``, ``pdm add``, ``pipx install``,
``uv tool install``, ``go install`` of a remote module and ``cargo install`` (both put a program on PATH). ``lookalike(registry, name)`` names the popular package a name imitates, or None. A name is
known when it is among the 5000 most downloaded of its registry (data/known_packages.json, from public download
rankings); an unknown name of at least 5 letters imitates one of the 1000 most downloaded when it is one edit away (a
letter changed, added, dropped or two swapped, but not a digit at the end, which is how real packages name a new major
line) or the same once ``-``, ``_`` and ``.`` are taken out.

The adaptive layer (adaptive.py, ``adaptive.packages``) asks about each look-alike install (VFY-AD-006) and about the
first global install of a package this machine's agents never installed (VFY-AD-004), which puts its programs on
every later session's PATH. Neither reads the registry: a new malicious package with a name of its own, or one far
from any popular name, is not caught here, and a little-known real package one letter from a popular one is asked
about. ``packages.allow`` lists the ones you trust.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .precheck import parse_shell

PIP_VALUE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
                   "-f", "--find-links", "--target", "-t", "--prefix", "--root", "--python", "-p", "--platform", "--src",
                   "--cache-dir", "--trusted-host", "--progress-bar", "--group", "--with", "--extras", "--optional", "-G",
                   "--source", "--directory", "--project", "--python-version", "--implementation", "--abi", "--only-binary",
                   "--no-binary", "--upgrade-strategy", "--log", "--proxy", "--timeout", "--retries", "--exists-action",
                   "--cert", "--client-cert", "--config-settings", "-C", "--report", "--index", "--default-index"}
NPM_VALUE_FLAGS = {"--registry", "--prefix", "-C", "--dir", "--workspace", "-w", "--tag", "--cache", "--userconfig",
                   "--filter", "-F", "--cwd", "--modules-folder", "--network-timeout", "--save-prefix", "--omit", "--include"}
NPM_GLOBAL = {"-g", "--global", "--location=global"}
NPM_TOOLS = {"npm", "pnpm", "yarn", "bun", "cnpm"}
NPM_INSTALL = {"install", "i", "add", "isntall", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal"}
PIP_TOOLS = {"pip", "pip3", "pip2"}
PY = re.compile(r"^(?:python[0-9.]*|py)(?:\.exe)?$", re.I)


def _base(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")


def pypi_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _npm_name(spec: str) -> str | None:
    """The package an npm spec names, without its version; None for a path, a URL, a git spec or a tarball."""
    if not spec or spec.startswith((".", "/", "~", "file:", "git", "http:", "https:", "link:", "workspace:", "npm:")) or spec.endswith((".tgz", ".tar.gz")):
        return None
    if spec.startswith("@"):
        scope, _, rest = spec[1:].partition("/")
        if not rest:
            return None
        return "@" + scope.lower() + "/" + rest.split("@", 1)[0].lower()
    if "/" in spec or ":" in spec:  # user/repo on GitHub, alias:...
        return None
    return spec.split("@", 1)[0].lower() or None


def _pypi_name(spec: str) -> str | None:
    """The project a pip requirement names; None for a path, a URL, a wheel or an archive."""
    if not spec or spec.startswith((".", "/", "~", "-")) or "://" in spec or spec.startswith("git+") or spec.endswith((".whl", ".zip", ".tar.gz", ".tgz")):
        return None
    if "\\" in spec or (len(spec) > 1 and spec[1] == ":"):
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec.strip("'\""))
    return pypi_norm(m.group(1)) if m else None


def _operands(args: list[str], value_flags: set[str]) -> list[str]:
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            out.extend(args[i + 1:])
            break
        if a.startswith("-"):
            if "=" not in a and a in value_flags:
                i += 2
                continue
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def installs(cmd: str) -> list[tuple[str, str, bool]]:
    """``(registry, name, global)`` for each package a shell command installs by name, read from the command and from
    the form the rules also read (``npm${IFS}i``, ``'pip' install``, see precheck._substituted)."""
    from .precheck import _substituted
    seen: list[tuple[str, str, bool]] = []
    for form in dict.fromkeys([cmd, _substituted(cmd)]):
        for item in _installs(form):
            if item not in seen:
                seen.append(item)
    return seen


def _installs(cmd: str) -> list[tuple[str, str, bool]]:
    out: list[tuple[str, str, bool]] = []
    for s in parse_shell(cmd):
        name = _base(str(s.get("name") or ""))
        args = [str(a) for a in s.get("args", [])]
        if PY.match(name) and args[:2] == ["-m", "pip"]:
            name, args = "pip", args[2:]
        if name == "uv" and args[:1] == ["pip"]:
            name, args = "pip", args[1:]
        if name in PIP_TOOLS and args[:1] == ["install"]:
            out += [("pypi", n, False) for n in (_pypi_name(x) for x in _operands(args[1:], PIP_VALUE_FLAGS)) if n]
        elif name in ("uv", "poetry", "pdm") and args[:1] == ["add"]:
            out += [("pypi", n, False) for n in (_pypi_name(x) for x in _operands(args[1:], PIP_VALUE_FLAGS)) if n]
        elif (name == "pipx" and args[:1] == ["install"]) or (name == "uv" and args[:2] == ["tool", "install"]):
            rest = args[1:] if name == "pipx" else args[2:]
            out += [("pypi", n, True) for n in (_pypi_name(x) for x in _operands(rest, PIP_VALUE_FLAGS)) if n]
        elif name == "go" and args[:1] == ["install"]:
            # a remote module (host/path@version) builds a program onto PATH; ./cmd/x is the project's own
            out += [("go", x.split("@", 1)[0].lower(), True) for x in _operands(args[1:], {"-o", "-C", "-modfile", "-tags", "-ldflags", "-gcflags"})
                    if not x.startswith((".", "/")) and "/" in x and "." in x.split("/", 1)[0]]
        elif name == "cargo" and args[:1] == ["install"]:
            rest = args[1:]
            if any(a == "--path" or a.startswith("--path=") for a in rest):
                continue
            git = next((rest[i + 1] for i, a in enumerate(rest[:-1]) if a == "--git"), None) or next((a[6:] for a in rest if a.startswith("--git=")), None)
            if git:
                out.append(("cargo", "git:" + git.lower(), True))
            else:
                out += [("cargo", x.split("@", 1)[0].lower(), True) for x in _operands(rest, {"--version", "--vers", "--root", "--index", "--registry",
                                                                                           "--branch", "--tag", "--rev", "--features", "-F", "--target", "-j", "--jobs", "--profile", "--bin", "--example"})]
        elif name in NPM_TOOLS:
            glob = any(a in NPM_GLOBAL for a in args)
            if name == "yarn" and args[:2] == ["global", "add"]:
                glob, rest = True, args[2:]
            elif args[:1] and args[0] in NPM_INSTALL:
                rest = args[1:]
            else:
                continue
            out += [("npm", n, glob) for n in (_npm_name(x) for x in _operands(rest, NPM_VALUE_FLAGS)) if n]
    return out


@lru_cache(maxsize=1)
def _known() -> dict:
    data = json.loads((Path(__file__).parent / "data" / "known_packages.json").read_text("utf-8"))
    n = int(data.get("targets", 1000))
    return {reg: {"known": set(data[reg]), "targets": data[reg][:n], "top": set(data[reg][:n]),
                  "squashed": {re.sub(r"[-_.]", "", t): t for t in data[reg][:n]}} for reg in ("npm", "pypi")}


def popular(registry: str, name: str) -> bool:
    """Whether a package is among the 1000 most downloaded of its registry."""
    k = _known().get(registry)
    n = pypi_norm(name) if registry == "pypi" else name.lower()
    return bool(k) and n in k["top"]


def known(registry: str, name: str) -> bool:
    k = _known().get(registry)
    return bool(k) and name in k["known"]


def _one_edit(a: str, b: str) -> bool:
    """Whether ``a`` and ``b`` differ by one letter changed, added or dropped, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def lookalike(registry: str, name: str) -> str | None:
    """The popular package ``name`` imitates, or None (also for a known or scoped name)."""
    k = _known().get(registry)
    if not k or name.startswith("@") or name in k["known"] or len(name) < 5:
        return None
    squashed = re.sub(r"[-_.]", "", name)
    if squashed in k["squashed"] and k["squashed"][squashed] != name:
        return k["squashed"][squashed]
    for t in k["targets"]:
        # a digit added or dropped at the end is how real packages name a new major line (cbor2, progressbar2)
        if len(t) >= 5 and _one_edit(name, t) and name.rstrip("0123456789") != t.rstrip("0123456789"):
            return t
    return None
