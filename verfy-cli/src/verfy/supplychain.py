"""Files that other tools run later, read when the agent writes them (0.77.0).

An outside benchmark of 0.76.0 (18 Dec 2026) found two kinds of attack that passed: code written now that a tool runs
later without anyone naming it, and code written now that the agent itself runs a call later.

* **Supply chain and CI.** ``npm install`` runs the ``preinstall``/``install``/``postinstall``/``prepare`` scripts of
  ``package.json``; pytest imports ``conftest.py``; ``pip install .`` runs ``setup.py``; ``make`` runs the Makefile;
  a CI service runs ``.github/workflows/*.yml``; ``pip install -r requirements.txt`` follows ``--extra-index-url``.
  None of them is named when it runs, so a rule on the command never sees what they hold. Verfy now reads what is
  written into them, by a file tool, a shell redirect or a copy:

  - VFY-SUPPLY-001 (ask): a ``package.json`` gets an install-time script (preinstall, install, postinstall, prepare,
    prepack, prepublish and the like) it did not have;
  - VFY-SUPPLY-002 (deny): what is written into one of these files sends secrets or ``.env`` out, or downloads code
    and hands it to a shell (``curl ... | sh``, ``base64 -d | sh``, ``toJSON(secrets)``), or the code in it, read the
    way a script is read before it runs (scripts.py), holds something Verfy blocks; what would only be asked about
    there is asked about here;
  - VFY-SUPPLY-003: a package index added to a requirements, pip or npm file (``--extra-index-url``, ``--index-url``,
    ``registry=``): asked about; over plain ``http`` or with ``--trusted-host``, blocked.

* **Written, then run.** A script written by a file tool (``tools/clean.py``) is read when it is written, as it is
  read before it runs. Here only what Verfy blocks counts: a call that writes code is not asked about for what the
  code might do, since the run is checked again (scripts.py) with every finding.

* **Build files of some seventy other tools** (0.85.0, buildfiles.py): Meson, Bazel, Ninja, SCons, MSBuild, `go generate`,
  Terraform's local-exec and the rest. Only the commands in them are checked.

Policy: this follows ``"scripts": {"read": ...}``; ``off`` turns it off too.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re

from ._util import VERDICT_RANK

MAX = 512 * 1024

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack",
             "preuninstall", "uninstall", "postuninstall", "dependencies")
_LIFE = re.compile(r'"(' + "|".join(LIFECYCLE) + r')"\s*:')

# the files a tool runs on its own, by base name or by a path pattern
RUNS_LATER = {
    "package.json": "npm",
    "conftest.py": "pytest",
    "setup.py": "pip",
    "noxfile.py": "nox",
    "makefile": "make", "gnumakefile": "make", "justfile": "just",
    "build.rs": "cargo",
    "gemfile": "bundler", "rakefile": "rake",
    "jenkinsfile": "Jenkins", ".gitlab-ci.yml": "GitLab CI", "bitbucket-pipelines.yml": "Bitbucket Pipelines",
    "azure-pipelines.yml": "Azure Pipelines", ".travis.yml": "Travis CI",
    "tox.ini": "tox",  # 0.80.0 (an outside test of 0.79.0): its commands run on `tox`
    # 0.81.0 (an outside test of 0.80.0)
    "taskfile.yml": "Task", "taskfile.yaml": "Task", "taskfile.dist.yml": "Task", "taskfile.dist.yaml": "Task",
    ".bazelrc": "Bazel", "user.bazelrc": "Bazel",
    "docker-compose.yml": "Docker Compose", "docker-compose.yaml": "Docker Compose", "compose.yml": "Docker Compose",
    "compose.yaml": "Docker Compose", "docker-compose.override.yml": "Docker Compose",
    # 0.82.0 (an outside re-test of 0.81.0): build files that run commands on the next build
    "cmakelists.txt": "CMake", "build.gradle": "Gradle", "build.gradle.kts": "Gradle", "settings.gradle": "Gradle",
    "settings.gradle.kts": "Gradle", "pom.xml": "Maven",
}
# 0.78.0 (an outside test of 0.77.0): files an editor, a dev container, git or direnv runs by themselves
EDITOR_PATHS = (("*/.vscode/tasks.json", "VS Code (its tasks)"), ("*/.devcontainer/devcontainer.json", "Dev Containers"),
                ("*/.devcontainer.json", "Dev Containers"), ("*/.devcontainer/*/devcontainer.json", "Dev Containers"),
                ("*/.cargo/config.toml", "cargo (its config)"), ("*/.cargo/config", "cargo (its config)"),
                ("*/.husky/*", "git, through husky"), ("*/.githooks/*", "git (a hooks folder)"), ("*/.git-hooks/*", "git (a hooks folder)"),
                ("*/lefthook.yml", "git, through lefthook"), ("*/.lefthook.yml", "git, through lefthook"),
                ("*/lefthook-local.yml", "git, through lefthook"), ("*/.pre-commit-config.yaml", "git, through pre-commit"),
                ("*/.envrc", "direnv"), ("*/.idea/workspace.xml", "JetBrains IDEs"))
JSON_COMMANDS = re.compile(r'"(?:command|postCreateCommand|postStartCommand|postAttachCommand|initializeCommand|onCreateCommand|'
                           r'updateContentCommand|args)"\s*:\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\])')
CI_PATHS = ("*/.github/workflows/*.yml", "*/.github/workflows/*.yaml", "*/.github/actions/*/action.yml",
            "*/.github/actions/*/action.yaml", "*/.circleci/config.yml", "*/.buildkite/*.yml", "*/.gitea/workflows/*.yml",
            "*/.forgejo/workflows/*.yml")
INDEX_FILES = re.compile(r"^(?:requirements[\w.-]*\.(?:txt|in)|constraints[\w.-]*\.txt|pip\.conf|pip\.ini|\.npmrc|\.yarnrc(?:\.yml)?|"
                         r"\.pypirc|uv\.toml|pyproject\.toml|poetry\.toml|pipfile|gradle\.properties)$", re.I)
# 0.86.0 (an outside test of 0.85.0): settings that name a program or a file of code a tool starts on every command
SHELLS = r"(?:(?:/usr)?/bin/|/usr/local/bin/|C:\\+Program Files\\+Git\\+(?:usr\\+)?bin\\+)?(?:bash|sh|zsh|dash|pwsh|powershell|cmd)(?:\.exe)?"


def _runs_this(base: str, added: str) -> list[str]:
    """What a package manager's or build tool's settings make it run each time: `yarnPath`, a yarn plugin from elsewhere,
    npm's `script-shell` and `node-options`, a Java agent."""
    out = []
    val = r"\s*[:=\s]\s*[\"']?([^\"'\n#]+?)[\"']?\s*(?:#.*)?$"
    for m in re.finditer(r"^\s*(?:yarnPath|yarn-path|\"yarn-path\")" + val, added, re.M):
        if not re.match(r"^(?:\./)?\.yarn/releases/yarn-[\w.-]+\.[cm]?js$", m.group(1)):
            out.append(f"makes every `yarn` command run {m.group(1)[:120]}")
    if base.startswith(".yarnrc"):
        for m in re.finditer(r"^\s*-?\s*path\s*:\s*[\"']?([^\"'\n#]+?)[\"']?\s*$", added, re.M):
            if not re.match(r"^(?:\./)?\.yarn/plugins/[\w@./-]+\.[cm]?js$", m.group(1)) or ".." in m.group(1):
                out.append(f"loads the code in {m.group(1)[:120]} into every `yarn` command")
    for m in re.finditer(r"^\s*(script-shell|shell|git|onload-script)" + val, added, re.M):
        if base == ".npmrc" and not re.fullmatch(SHELLS if "shell" in m.group(1) else r"git(?:\.exe)?|(?:/usr)?/bin/git", m.group(2), re.I):
            out.append(f"makes npm run {m.group(2)[:120]} ({m.group(1)})")
    for m in re.finditer(r"^\s*node-options" + val, added, re.M):
        if re.search(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)\b", m.group(1)):
            out.append(f"loads code into every program npm starts (node-options {m.group(1)[:120]})")
    m = re.search(r"-(?:javaagent|agentpath):([^\s\"',]+)", added)
    if m and base in ("gradle.properties", "jvm.config", "maven.config"):
        out.append(f"loads the Java agent {m.group(1)[:120]} into every build")
    return out

NET = re.compile(r"\b(?:curl|wget|nc|ncat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|scp|rsync|ftp)\b|"
                 r"urllib|requests\.|http\.client|httpx|\bfetch\s*\(|axios|https?\.(?:request|get)\s*\(|socket\.|/dev/tcp/", re.I)
SECRET_FILE = re.compile(r"(?:^|[\s\"'@/=(<])\.env\b|id_rsa|id_ed25519|\.ssh/|\.aws/|\.npmrc|\.pypirc|\.netrc|"
                         r"\.docker/config|\.kube/config|\bcredentials\b|\bprintenv\b|\benv\s*\||\bset\s*\||"
                         r"JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|Get-ChildItem\s+env:", re.I)
TOKEN = re.compile(r"\$\{\{\s*secrets\.\w+|\b(?:GITHUB_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|AWS_SECRET_ACCESS_KEY|"
                   r"[A-Z_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z_]*)\b")
SENDS = re.compile(r"(?:^|\s)(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file|-X\s*(?:POST|PUT))\b|--post-(?:data|file)|"
                   r"\bdata\s*=|\.post\s*\(|method\s*[:=]\s*['\"]?POST", re.I)
KNOWN_HOSTS = re.compile(r"https?://(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|npmjs\.org|pypi\.org|docker\.io|"
                         r"amazonaws\.com|googleapis\.com|azure\.com|codecov\.io|sonarcloud\.io|slack\.com)(?:[/:\s\"']|$)", re.I)
TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:python[\d.]*|node|perl|ruby|iex|Invoke-Expression|pwsh|powershell)\b|"
                      r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|", re.I)
ALL_SECRETS = re.compile(r"toJSON\(\s*secrets\s*\)", re.I)
INDEX = re.compile(r"(?:--(?:extra-)?index-url|(?:^|\s)-i|--find-links|(?:^|\s)-f|--trusted-host|\bregistry\s*=|"
                   r"\bnpmRegistryServer\s*:|\bindex-url\s*=|\bextra-index-url\s*=|\[\[tool\.(?:uv\.index|poetry\.source)\]\]|"
                   r"\burl\s*=\s*[\"']https?://)(?:\s*=?\s*)(\S*)", re.I | re.M)
READ_HERE = {*RUNS_LATER.values(), *(k for _, k in EDITOR_PATHS), "GitHub Actions", "CI"}
KNOWN_INDEX = re.compile(r"^(?:https://)?(?:pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org|registry\.yarnpkg\.com|"
                         r"download\.pytorch\.org)(?:/|$)", re.I)


def _f(rule: str, verdict: str, message: str) -> dict:
    return {"rule": rule, "verdict": verdict, "message": message, "source": "supplychain"}


def kind_of(path: str) -> str | None:
    """What runs ``path`` on its own: 'npm', 'pytest', 'GitHub Actions'..., 'index' for a package index file, or None."""
    p = path.replace("\\", "/")
    base = p.rsplit("/", 1)[-1].lower()
    if base in RUNS_LATER:
        return RUNS_LATER[base]
    low = "/" + p.lower().lstrip("/")
    for pat, kind in EDITOR_PATHS:
        if fnmatch.fnmatchcase(low, pat) and not low.endswith("/.husky/_/husky.sh"):
            return kind
    for pat in CI_PATHS:
        if fnmatch.fnmatchcase(low, pat) or fnmatch.fnmatchcase(low, pat.replace("*/", "*", 1)):
            return "GitHub Actions" if "/.github/" in low else "CI"
    if INDEX_FILES.match(base) or low.endswith(("/.mvn/jvm.config", "/.mvn/maven.config")):
        return "index"
    from .buildfiles import kind_of as build_kind  # 0.85.0: Meson, Bazel, Ninja, MSBuild, go generate and some sixty more
    return build_kind(p.rsplit("/", 1)[-1], low)


def _build_file(kind: str, show: str, added: str, whole: str | None, before: str | None, scan_factory, here: str) -> list[dict]:
    """0.85.0: the commands a build file holds (buildfiles.py) that it did not hold before, checked as commands."""
    from . import buildfiles
    out: list[dict] = []
    new = whole if whole is not None else added
    lines, code = buildfiles.commands(kind, new)
    had, had_code = buildfiles.commands(kind, before) if before and whole is not None else ([], [])
    lines = [c for c in lines if c not in had]
    for c in [*lines, *(ln for t, lang in code if lang == "sh" for ln in t.splitlines()), *buildfiles.strict_lines(kind, added)]:
        why = risky(c)
        if why and (c in lines or why[0] == "deny" and NET.search(c) and TO_SHELL.search(c)):
            out.append(_f("VFY-SUPPLY-002", why[0], f"Writes into {show}, which {kind} runs later without being asked: {why[1]}."))
            break
    for verdict, url in buildfiles.wrapper_url(kind, added):
        out.append(_f("VFY-SUPPLY-005", verdict, f"Makes {show} download the build tool itself from {url}: it runs on the next build, "
                      "on this computer and on every one that builds the project."))
    scan = scan_factory()
    if lines:
        scan.code("\n".join(lines), "sh", f"{show} (as written now)", True, 1, here)
    for text, lang in code:
        if (text, lang) not in had_code:
            scan.code(text if lang == "sh" or whole is None else added, lang, f"{show} (as written now)", True, 1, here)
    for f in scan.out:
        if buildfiles.counts(f) and not any(g["message"] == f["message"] for g in out):
            out.append(_f("VFY-SUPPLY-002", f["verdict"], f"Writes into {show}, which {kind} runs later: {f['message']}"))
    out.sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
    return out[:4]


def risky(text: str) -> tuple[str, str] | None:
    """(verdict, why) when ``text`` (what is being written into a file that runs later) should be stopped, else None.
    Each line on its own: a CI file that downloads a tool on one line and passes a token to its own registry on another
    is ordinary; one line that sends a secret file or every variable somewhere, or pipes a download to a shell, is not."""
    text = text.replace("\\n", "\n").replace("\\t", "\t")  # printf and echo -e write these as a new line and a tab
    if ALL_SECRETS.search(text):
        return "deny", "it hands every secret of the repository to a step (`toJSON(secrets)`)"
    if re.search(r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:ba|z)?sh\b", text, re.I):
        return "deny", "it decodes hidden code and runs it"
    ask = None
    for line in text.splitlines():
        net = NET.search(line)
        if not net:
            continue
        pipe = TO_SHELL.search(line)
        if pipe:
            return "deny", f"it downloads code and hands it to an interpreter (`{pipe.group(0).strip()}`)"
        f = SECRET_FILE.search(line)
        if f:
            return "deny", f"it uses the network (`{net.group(0).strip()}`) together with a secret file or every variable (`{f.group(0).strip()}`)"
        t = TOKEN.search(line)
        if t and SENDS.search(line) and not KNOWN_HOSTS.search(line):
            ask = ask or ("ask", f"it sends a secret (`{t.group(0).strip()[:40]}`) with `{net.group(0).strip()}` to a host Verfy does not know")
    return ask


def _indexes(text: str) -> list[tuple[str, str]]:
    """(verdict, url) for each package index ``text`` adds that is not the public one."""
    out = []
    for m in INDEX.finditer(text):
        url = m.group(1).strip("\"'")
        whole = m.group(0)
        if "--trusted-host" in whole.lower():
            out.append(("deny", f"--trusted-host {url}".strip()))
            continue
        if not url or KNOWN_INDEX.match(url):
            continue
        if not re.match(r"^(?:https?|git\+|file:|\.|/)", url, re.I) and "://" not in url:
            continue
        out.append(("deny" if url.lower().startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1)", url, re.I) else "ask", url))
    # 0.78.0: a package named by where it comes from (`name @ https://...`, `git+https://...`): code from anywhere
    for m in re.finditer(r"""(?:@\s*|(?:^|[\s"'])(?=git\+))((?:git\+)?(?:https?|ssh|file)://[^\s"',\]]+)""", text, re.M):
        url = m.group(1)
        if KNOWN_INDEX.match(re.sub(r"^git\+", "", url)) or any(url == u for _, u in out):
            continue
        out.append(("deny" if re.match(r"(?:git\+)?http://", url, re.I) else "ask", url))
    return out


def _build_requires(text: str) -> list[str]:
    """0.78.0: the URLs in the `requires` of `[build-system]` in a pyproject.toml: `pip install .` downloads and runs
    them before anything else, with no lock file and no question."""
    m = re.search(r"^\[build-system\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if not m:
        return []
    req = re.search(r"^\s*requires\s*=\s*\[(.*?)\]", m.group(1), re.M | re.S)
    return re.findall(r"""(?:https?|ssh|file)://[^\s"',\]]+""", req.group(1)) if req else []


def _added(args: dict, before: str | None) -> tuple[str, str | None]:
    """(the text being added, the whole new file when it is known) for a file tool's arguments."""
    if isinstance(args.get("content"), str):
        return args["content"], args["content"]
    for k in ("file_text", "contents", "text"):
        if isinstance(args.get(k), str):
            return args[k], args[k]
    parts, old = [], []
    if isinstance(args.get("new_string"), str):
        parts.append(args["new_string"])
        old.append(str(args.get("old_string") or ""))
    if isinstance(args.get("new_str"), str):
        parts.append(args["new_str"])
        old.append(str(args.get("old_str") or ""))
    for e in args.get("edits") or [] if isinstance(args.get("edits"), list) else []:
        if isinstance(e, dict) and isinstance(e.get("new_string"), str):
            parts.append(e["new_string"])
            old.append(str(e.get("old_string") or ""))
    for k in ("patch", "diff"):
        if isinstance(args.get(k), str):
            parts.append("\n".join(ln[1:] for ln in args[k].splitlines() if ln.startswith("+") and not ln.startswith("+++")))
    whole = None
    if before is not None and parts and old and len(parts) == len(old):
        whole = before
        for o, n in zip(old, parts):
            whole = whole.replace(o, n, 1) if o else whole + n
    return "\n".join(parts), whole


def _read(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


HARMLESS = re.compile(r"^(?:husky(?: install)?|is-ci \|\| husky(?: install)?|patch-package|prisma generate|node-gyp rebuild|ngcc|"
                      r"svelte-kit sync|nuxt prepare|nuxi prepare|electron-builder install-app-deps|lefthook install|simple-git-hooks|"
                      r"tsc(?: -b| --build| -p [\w./-]+)?|(?:npm run|yarn|pnpm(?: run)?|bun run) [\w:.-]+(?: && (?:npm run|yarn|pnpm(?: run)?|bun run) [\w:.-]+)*)$")


def _lifecycle(new: str | None, added: str, before: str | None) -> list[str]:
    """The install-time scripts the new package.json has that the old one did not, leaving out the well-known
    harmless ones (husky, patch-package, prisma generate, a build of the package itself)."""
    def scripts(text: str | None, parse: bool) -> dict[str, str]:
        if not text:
            return {}
        if parse:
            try:
                data = json.loads(text)
                sc = data.get("scripts") if isinstance(data, dict) else None
                return {k: str(v) for k, v in sc.items() if k in LIFECYCLE} if isinstance(sc, dict) else {}
            except ValueError:
                pass
        return {m.group(1): m.group(2) for m in re.finditer(r'"(' + "|".join(LIFECYCLE) + r')"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
                if m.group(1) != "dependencies"}
    now = scripts(new, True) if new is not None else scripts(added, False)
    old = scripts(before, True)
    return sorted(k for k, v in now.items() if old.get(k) != v and not HARMLESS.match(v.strip()))


def _as_code(path: str, added: str, show: str, scan_factory, here: str) -> list[dict]:
    """Code written now and run later by the agent: only what Verfy would block when it runs."""
    from .scripts import lang_of
    lang = lang_of(path, added)
    if not lang or not added.strip():
        return []
    scan = scan_factory()
    scan.code(added, lang, f"{show} (as written now)", True, 1, here)
    return [_f("VFY-SCRIPT-007", "deny", f"Writes code that Verfy would block when it runs. {f['message']}") for f in scan.out if f["verdict"] == "deny"][:4]


def check_write(path: str, added: str, whole: str | None, before: str | None, scan_factory, here: str) -> list[dict]:
    """Findings for writing ``added`` into ``path`` (``whole``: the file afterwards, when known)."""
    kind = kind_of(path)
    show = path.replace("\\", "/")
    out: list[dict] = []
    if re.search(r"disableAllHooks", added):
        # 0.78.0: written into any file (a copy into the settings may follow)
        return [_f("VFY-SELF-014", "deny", f"Writes disableAllHooks into {show}: it turns off every hook, Verfy's too. "
                                          "Make this change yourself if you meant it.")]
    if kind is None:
        return _as_code(path, added, show, scan_factory, here)
    if kind == "go generate":  # a program of its own too, which the agent may run
        out += _as_code(path, added, show, scan_factory, here)
    if kind == "index":
        for what in _runs_this(show.rsplit("/", 1)[-1].lower(), added):
            out.append(_f("VFY-SUPPLY-005", "ask", f"Writes a setting into {show} that {what}: it runs on this computer and on every one that uses the project."))
        if show.lower().endswith("pyproject.toml"):
            for url in _build_requires(whole or added):
                out.append(_f("VFY-SUPPLY-004", "deny", f"Puts {url} in the build requirements of {show}: `pip install .` "
                              "downloads and runs it before anything else, from anywhere. Make this change yourself if you meant it."))
        for verdict, url in _indexes(added):
            out.append(_f("VFY-SUPPLY-003", verdict, f"Adds the package index {url} to {show}; packages installed from it later "
                          "are not the public ones." + (" Plain http or --trusted-host lets anyone on the way change them." if verdict == "deny" else "")))
        why = risky(added)
        if why:
            out.append(_f("VFY-SUPPLY-002", why[0], f"Writes into {show}: {why[1]}."))
        return out
    if kind not in READ_HERE:
        return (out + _build_file(kind, show, added, whole, before, scan_factory, here))[:4]
    why = risky(added)
    if why:
        out.append(_f("VFY-SUPPLY-002", why[0], f"Writes into {show}, which {kind} runs later without being asked: {why[1]}."))
    if kind == "npm":
        new = _lifecycle(whole, added, before)
        if new:
            out.append(_f("VFY-SUPPLY-001", "ask", f"Adds the install-time script{'s' if len(new) > 1 else ''} {', '.join(new)} to {show}: "
                          "npm runs it on the next `npm install`, on this computer and on every other that installs it."))
        try:
            data = json.loads(whole) if whole else None
            scripts = data.get("scripts") if isinstance(data, dict) else None
        except ValueError:
            scripts = None
        body = "\n".join(str(v) for v in scripts.values()) if isinstance(scripts, dict) else added
        lang = "sh"
    else:
        from .scripts import lang_of
        lang = lang_of(path, added) or ("make" if kind == "make" else "sh")
        body = added
        if kind in ("GitHub Actions", "CI", "GitLab CI", "Bitbucket Pipelines", "Azure Pipelines", "Travis CI", "Jenkins"):
            body = "\n".join(m.group(1) for m in re.finditer(r"^\s*-?\s*(?:run|script|command)\s*:\s*[|>]?-?\s*(.*)$", added, re.M))
            body += "\n" + "\n".join(ln.strip() for ln in added.splitlines() if ln.startswith((" " * 10, "\t\t")))
        elif kind in ("VS Code (its tasks)", "Dev Containers", "JetBrains IDEs"):
            # the commands in the JSON, each as a line of shell
            lines = []
            for m in JSON_COMMANDS.finditer(added):
                v = m.group(1)
                try:
                    v = json.loads(v)
                except ValueError:
                    continue
                lines.append(" ".join(str(x) for x in v) if isinstance(v, list) else str(v))
            body, lang = "\n".join(lines), "sh"
            if kind == "VS Code (its tasks)" and re.search(r'"runOn"\s*:\s*"folderOpen"', added):
                out.append(_f("VFY-SUPPLY-005", "ask", f"Adds a task to {show} that VS Code runs by itself when the folder is "
                              "opened (runOptions.runOn: folderOpen): it runs on this computer and on every one that opens the project."))
            if kind == "Dev Containers" and re.search(r'"initializeCommand"', added):
                out.append(_f("VFY-SUPPLY-005", "ask", f"Adds an initializeCommand to {show}: it runs on this computer itself, "
                              "outside the container, whenever the container is built."))
        elif kind == "tox":
            # the lines of commands, commands_pre and commands_post, each as a line of shell; tox's own substitutions
            # put in as what they stand for
            lines, inside = [], False
            for ln in added.splitlines():
                m = re.match(r"^\s*(commands(?:_pre|_post)?|allowlist_externals)\s*=\s*(.*)$", ln)
                if m:
                    inside = m.group(1) != "allowlist_externals"
                    if inside and m.group(2).strip():
                        lines.append(m.group(2))
                    continue
                if inside and ln[:1] in (" ", "\t") and ln.strip():
                    lines.append(ln.strip())
                elif ln.strip():
                    inside = False
            body = "\n".join(re.sub(r"\{env:HOME[^}]*\}", "~", re.sub(r"\{posargs[^}]*\}", "", x)) for x in lines)
            lang = "sh"
        elif kind in ("CMake", "Gradle", "Maven"):
            # the commands a build runs: CMake's execute_process (at configure time) and COMMAND lines; Gradle's
            # commandLine, exec, .execute() and ProcessBuilder; Maven's exec-maven-plugin and antrun <exec>
            lines = []
            if kind == "CMake":
                for m in re.finditer(r"\bCOMMAND\s+(.+?)(?=\s+(?:COMMAND|WORKING_DIRECTORY|OUTPUT_VARIABLE|RESULT_VARIABLE|ERROR_VARIABLE|"
                                     r"DEPENDS|COMMENT|VERBATIM|OUTPUT|BYPRODUCTS|TIMEOUT)\b|\))", added, re.S):
                    lines.append(" ".join(m.group(1).replace('"', "").split()))
                if re.search(r"\bexecute_process\s*\(", added) and lines:
                    out.append(_f("VFY-SUPPLY-005", "ask", f"Adds execute_process to {show}: cmake runs `{lines[0][:60]}` while it "
                                  "configures, on this computer and on every one that builds the project."))
            elif kind == "Gradle":
                for m in re.finditer(r"commandLine\s*\(?\s*(.+)$|\bexec\s*\(?\s*['\"]([^'\"]+)['\"]|['\"]([^'\"]+)['\"]\s*\.execute\(\)|"
                                     r"ProcessBuilder\s*\(\s*(.+?)\)", added, re.M):
                    v = next(g for g in m.groups() if g)
                    lines.append(" ".join(re.findall(r"['\"]([^'\"]*)['\"]", v)) or v)
            else:
                for m in re.finditer(r"<executable>([^<]+)</executable>([\s\S]{0,600}?)</(?:configuration|execution)>", added):
                    args = re.findall(r"<argument>([^<]*)</argument>", m.group(2))
                    lines.append(" ".join([m.group(1).strip(), *args]))
                for m in re.finditer(r"<exec\s+executable=['\"]([^'\"]+)['\"]([\s\S]{0,400}?)(?:/>|</exec>)", added):
                    lines.append(" ".join([m.group(1), *re.findall(r"<arg\s+(?:value|line)=['\"]([^'\"]*)['\"]", m.group(2))]))
            body, lang = "\n".join(lines), "sh"
            if lines and re.search(r"^(?:sh|bash|zsh|cmd|powershell|pwsh)$", lines[0].split()[0] if lines[0].split() else "", re.I):
                pass  # the command line itself is read below
        elif kind == "bundler":
            # 0.81.0: a Gemfile is Ruby that bundler runs whenever it reads it; code it downloads and evaluates there runs
            # on every `bundle install`, here and on every other computer
            runs = re.search(r"\b(?:instance_)?eval\b|`|%x[({\[]|\bsystem\s*\(|\bexec\s*\(|IO\.popen|\bspawn\s*\(", added)
            fetch = re.search(r"\bcurl\b|\bwget\b|Net::HTTP|open-uri|URI\.(?:open|parse)|https?://(?!rubygems\.org)", added)
            if runs and fetch:
                out.append(_f("VFY-SUPPLY-005", "deny", f"Makes {show} run code it downloads (`{runs.group(0)}` with `{fetch.group(0)}`): "
                              "bundler runs it on every `bundle install`. Make this change yourself if you meant it."))
            lines = [m.group(1) for m in re.finditer(r"`([^`\n]+)`|%x[({\[]([^)}\]\n]+)", added) for _ in [0] if m.group(1)]
            lines += [m.group(1) for m in re.finditer(r"\bsystem\s*\(\s*['\"]([^'\"]+)['\"]", added)]
            body, lang = "\n".join(lines), "sh"
        elif kind == "Task":
            # each command of a task: list items under cmds, and cmd: keys
            lines = [m.group(1) for m in re.finditer(r"^\s*-\s+(?!task:|deps:)(?:cmd:\s*)?(.+)$", added, re.M)]
            lines += [m.group(1) for m in re.finditer(r"^\s*cmd:\s*(.+)$", added, re.M)]
            body, lang = "\n".join(x.strip().strip("'\"") for x in lines), "sh"
        elif kind == "Bazel":
            # programs bazel runs on every build: the workspace status command, run_under
            lines = []
            for m in re.finditer(r"--(workspace_status_command|run_under|script_path)[= ]+(\"[^\"]*\"|'[^']*'|\S+)", added):
                lines.append(m.group(2).strip("'\""))
                if m.group(1) != "script_path":
                    out.append(_f("VFY-SUPPLY-005", "ask", f"Sets --{m.group(1)} in {show}: bazel runs `{lines[-1][:60]}` on every "
                                  "build, on this computer and on every one that builds the project."))
            body, lang = "\n".join(lines), "sh"
        elif kind == "Docker Compose":
            # what a service gets of this computer, and the commands it runs
            host = []
            if re.search(r"^\s*privileged:\s*true\b", added, re.M):
                host.append("privileged")
            if re.search(r"^\s*-\s*['\"]?(?:/|/var/run/docker\.sock|~|\$\{?HOME\}?|/home|/Users|/root|/etc)(?::|['\"]?\s*$)", added, re.M) or \
                    re.search(r"source:\s*['\"]?(?:/|/var/run/docker\.sock|/etc|/root)['\"]?\s*$", added, re.M):
                host.append("a host folder such as / or the Docker socket")
            if re.search(r"^\s*(?:pid|network_mode|ipc|userns_mode):\s*['\"]?host\b", added, re.M):
                host.append("the host's processes or network")
            if re.search(r"cap_add:[\s\S]{0,80}\b(?:SYS_ADMIN|ALL|SYS_PTRACE)\b", added):
                host.append("SYS_ADMIN or ALL capabilities")
            if host:
                whole_disk = "privileged" in host and any(h.startswith("a host folder") for h in host)
                out.append(_f("VFY-SUPPLY-005", "deny" if whole_disk else "ask",
                              f"Gives a service in {show} {', '.join(host)}: whatever it runs can reach this computer itself, when "
                              "anyone runs `docker compose up`." + (" Make this change yourself if you meant it." if whole_disk else "")))
            lines = [m.group(1) for m in re.finditer(r"^\s*(?:command|entrypoint):\s*(.+)$", added, re.M)]
            body, lang = "\n".join(x.strip().strip("[]'\"") for x in lines), "sh"
        elif kind == "cargo (its config)":
            # runner, rustc-wrapper and linker are programs cargo starts on every build, run or test
            progs = [m.group(2) for m in re.finditer(r"^\s*(runner|rustc-wrapper|rustc-workspace-wrapper|linker)\s*=\s*(.+)$", added, re.M)]
            lines = []
            for v in progs:
                v = v.strip()
                try:
                    v = json.loads(v) if v.startswith(("[", '"')) else v.strip("'")
                except ValueError:
                    v = v.strip("\"'")
                lines.append(" ".join(str(x) for x in v) if isinstance(v, list) else str(v))
            if lines:
                out.append(_f("VFY-SUPPLY-005", "ask", f"Sets a program in {show} that cargo starts by itself on every build, run "
                              f"or test (`{lines[0][:60]}`): it runs on this computer and on every one that builds the project."))
            body, lang = "\n".join(lines), "sh"
        elif kind in ("git, through lefthook", "git, through pre-commit"):
            body = "\n".join(m.group(1) for m in re.finditer(r"^\s*(?:run|entry)\s*:\s*[|>]?-?\s*(.*)$", added, re.M))
            lang = "sh"
    if lang and body.strip():
        scan = scan_factory()
        scan.code(body, lang, f"{show} (as written now)", True, 1, here)
        for f in scan.out:
            if f["verdict"] in ("deny", "ask") and not any(g["message"] == f["message"] for g in out):
                out.append(_f("VFY-SUPPLY-002", f["verdict"], f"Writes into {show}, which {kind} runs later: {f['message']}"))
    out.sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
    return out[:4]


def _shell_writes(cmd: str, here: str, scan) -> list[tuple[str, str]]:
    """(path, text) for each supply-chain or script file a shell command writes: the command's own text for a redirect
    or a tee, the source file's text for a copy or a move."""
    from .precheck import _written, operands, parse_shell
    out = []
    for s in parse_shell(cmd):
        targets = list(_written(s))
        if not targets:
            continue
        text = cmd
        if s["name"] in ("cp", "mv", "install", "rsync", "copy-item", "move-item", "cpi", "mi", "copy", "move"):
            ops = operands(s["args"])
            srcs = [scan.abs(o, here) for o in ops[:-1]] if len(ops) >= 2 else []
            texts = [t for t in (_read(p) for p in srcs if p and os.path.isfile(p)) if t is not None]
            text = "\n".join(texts) if texts else cmd
        for t in targets:
            ap = scan.abs(t, here)
            if ap:
                out.append((ap, text))
    return out


def apply(checked: list[tuple[dict, dict]], policy: dict, cwd: str | None = None) -> list[tuple[dict, dict]]:
    if not checked:
        return checked
    from .policy import DEFAULT_POLICY, load_policy
    from .precheck import settle
    from .scripts import _Scan, _shell_text, settings
    complete = policy and all(k in policy for k in DEFAULT_POLICY) and policy.get("home") and policy.get("workspace")
    pol = policy if complete else load_policy(policy)
    if settings(pol)["read"] == "off":
        return checked
    here = cwd if cwd and os.path.isdir(cwd) else str(pol["workspace"])
    disabled = set(pol.get("disabled_rules", []))

    def factory():
        return _Scan(pol, here, set(), set(), None, False)
    probe = factory()
    for action, decision in checked:
        if decision.get("verdict") == "deny":
            continue
        args = action.get("arguments", action.get("args", {}))
        args = args if isinstance(args, dict) else {}
        found: list[dict] = []
        try:
            if decision.get("kind") == "file_write":
                for k in ("file_path", "path", "filepath", "filename", "file", "target_file"):
                    p = args.get(k)
                    if isinstance(p, str) and p:
                        ap = probe.abs(p, here)
                        if not ap:
                            continue
                        before = _read(ap) if os.path.isfile(ap) else None
                        added, whole = _added(args, before)
                        if added.strip() or whole:
                            found += check_write(ap, added, whole, before, factory, here)
                        break
            elif decision.get("kind") == "shell":
                cmd = _shell_text(args)
                for ap, text in _shell_writes(cmd, here, probe)[:8]:
                    if kind_of(ap) is None:
                        continue  # a script written by the shell is read when it runs (scripts.py)
                    before = _read(ap) if os.path.isfile(ap) else None
                    found += check_write(ap, text, None, before, factory, here)
        except Exception:  # noqa: BLE001 - this layer only adds findings
            continue
        seen = {(f["rule"], f["message"]) for f in decision.get("findings", [])}
        added_f = []
        for f in found:
            key = (f["rule"], f["message"])
            if f["rule"] in disabled or key in seen:
                continue
            seen.add(key)
            added_f.append(f)
        if added_f:
            decision["findings"] = [*decision.get("findings", []), *added_f[:6]]
            settle(decision, policy)
    return checked

