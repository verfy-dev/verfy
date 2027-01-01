"""Pre-check an agent action before it runs.

An action is what an MCP client sends in ``tools/call``::

    {"tool": "run_command", "server": "shell", "arguments": {"command": "rm -rf ~"}}

``check(action, policy)`` returns ``allow``, ``ask`` or ``deny`` with the
rules that fired. Verfy works out what kind of action it is (shell, file,
network, payment, message, SQL) from the tool name and its arguments, so it
needs no per-tool configuration.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from ._util import (
    PATTERNS, VERDICT_RANK, first_match, flatten_strings, host_match, is_within, name_match, normpath,
    resolve, rx, scan_secrets, to_posix, words,
)
from .policy import DEFAULT_POLICY, load_policy

VERSION = "verfy.check/1"

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
WRAPPERS = {"nohup", "time", "command", "builtin", "exec", "nice", "ionice", "stdbuf", "timeout", "watch", "caffeinate", "busybox", "toybox",
            "strace", "ltrace", "unshare", "setsid", "flock", "chroot", "parallel"}
SHELL_WORDS = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "{", "}", "!", "coproc"}
FIND_FILTERS = ("-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-newer", "-mtime", "-mmin", "-size")
BAD_SCHEMES = ("gopher", "dict", "ldap", "ldaps", "tftp", "netdoc", "jar")
PRIVATE_HOST = r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)"
NETWORK_CMDS = {"curl", "wget", "nc", "ncat", "netcat", "scp", "rsync", "ftp", "sftp", "http", "https", "httpie", "telnet", "socat", "aria2c", "Invoke-WebRequest", "iwr", "irm", "nslookup", "dig", "host", "drill", "Resolve-DnsName"}
READERS = {"cat", "less", "more", "head", "tail", "base64", "xxd", "od", "strings", "grep", "egrep", "rg", "awk", "sed", "cut", "sort", "uniq", "tac", "nl", "bat", "jq", "gpg", "openssl", "cp", "scp", "rsync", "tar", "zip", "7z", "source", "."}
SYSTEM_DIRS = {"/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var", "/System", "/Library", "/Applications", "/Users", "/private"}
WINDOWS_DIRS = {"/c/windows", "/c/program files", "/c/program files (x86)", "/c/programdata", "/c/users"}
SECRET_ENV = r"\$\{?[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL|ACCESS_KEY|AUTH)[A-Za-z0-9_]*\}?"
CONTENT_KEYS = {"content", "contents", "text", "data", "body", "new_string", "old_string", "patch", "diff", "new_str", "file_text", "edits"}
EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")

PUBLISH = {
    "npm": {"publish", "unpublish", "deprecate"}, "pnpm": {"publish"}, "yarn": {"publish", "npm"},
    "twine": {"upload"}, "cargo": {"publish", "yank"}, "gem": {"push", "yank"}, "poetry": {"publish"},
    "flit": {"publish"}, "docker": {"push"}, "podman": {"push"},
    "kubectl": {"delete", "apply", "replace", "scale", "rollout", "drain", "edit", "patch", "create", "cordon", "taint"},
    "helm": {"install", "upgrade", "uninstall", "delete", "rollback"},
    "terraform": {"apply", "destroy", "import", "taint"}, "tofu": {"apply", "destroy", "import"},
    "pulumi": {"up", "destroy", "update"}, "fly": {"deploy", "destroy"}, "flyctl": {"deploy", "destroy"},
    "firebase": {"deploy"}, "wrangler": {"deploy", "publish"}, "serverless": {"deploy", "remove"},
    "sls": {"deploy", "remove"}, "heroku": {"destroy", "releases:rollback", "ps:scale", "config:set", "apps:destroy"},
}


def _f(rule: str, verdict: str, message: str) -> dict:
    return {"rule": rule, "verdict": verdict, "message": message}


# ---------------------------------------------------------------- shell parsing

_ANSI_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
                "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c(cmd: str, i: int) -> tuple[str, int]:
    """0.69.0: ``$'...'`` (bash's ANSI-C quoting) read as the shell reads it: ``$'\\x72\\x6d'`` is ``rm``. ``cmd[i]`` is the ``$``;
    returns the text and the index after the closing quote."""
    out: list[str] = []
    j, n = i + 2, len(cmd)
    while j < n:
        c = cmd[j]
        if c == "'":
            return "".join(out), j + 1
        if c == "\\" and j + 1 < n:
            d = cmd[j + 1]
            if d in _ANSI_SIMPLE:
                out.append(_ANSI_SIMPLE[d])
                j += 2
                continue
            if d == "x" or d in "uU":
                width = 2 if d == "x" else 4 if d == "u" else 8
                m = re.match(r"[0-9A-Fa-f]{1,%d}" % width, cmd[j + 2:])
                if m:
                    v = int(m.group(0), 16)
                    out.append(chr(v) if v <= 0x10FFFF else "?")
                    j += 2 + len(m.group(0))
                    continue
            if d in "01234567":
                m = re.match(r"[0-7]{1,3}", cmd[j + 1:])
                out.append(chr(int(m.group(0), 8) & 0xFF))
                j += 1 + len(m.group(0))
                continue
            out.append("\\" + d)
            j += 2
            continue
        out.append(c)
        j += 1
    return "".join(out), n


_BRACE = re.compile(r"^([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$")


def _brace(word: str) -> list[str]:
    """0.69.0: an unquoted ``{a,b,c}`` as bash expands it, into separate words: ``{rm,-rf,~}`` is ``rm -rf ~``. One
    group, not nested; a ``${...}`` variable, ``$(...)`` or a backtick is left as it is."""
    m = _BRACE.match(word)
    if not m or m.group(1).endswith("$") or "$(" in word or "`" in word:
        return [word]
    parts = m.group(2).split(",")
    if len(parts) > 64:
        return [word]
    return [w for w in (m.group(1) + x + m.group(3) for x in parts) if w]


def tokenize(cmd: str) -> list[dict]:
    """Split a command line into simple commands.

    Each segment has ``argv``, redirect targets (``out``/``inp``) and a
    ``pipe`` number shared by commands joined with ``|``.
    """
    segs: list[dict] = []
    cur = {"argv": [], "out": [], "inp": [], "pipe": 0}
    pipe = 0
    tok: list[str] = []
    has_tok = False
    redirect = None  # "out" | "inp" | "skip"
    i, n = 0, len(cmd)
    q = None
    depth = 0
    quoted = False  # 0.69.0: a quoted or escaped word is not brace-expanded

    def end_token():
        nonlocal tok, has_tok, redirect, quoted
        if has_tok:
            t = "".join(tok)
            if redirect:
                if redirect != "skip" and not t.startswith("&"):
                    cur[redirect].append(t)
                redirect = None
            else:
                cur["argv"].extend([t] if quoted else _brace(t))
        tok, has_tok, quoted = [], False, False

    def end_seg(new_pipe: bool):
        nonlocal cur, pipe
        end_token()
        if cur["argv"] or cur["out"] or cur["inp"]:
            segs.append(cur)
        if new_pipe:
            pipe += 1
        cur = {"argv": [], "out": [], "inp": [], "pipe": pipe}

    while i < n:
        c = cmd[i]
        if q == "'":
            if c == "'":
                q = None
            else:
                tok.append(c)
            i += 1
            continue
        if q == '"':
            if c == "\\" and i + 1 < n and cmd[i + 1] in '$`"\\\n':
                tok.append(cmd[i + 1])
                i += 2
                continue
            if c == '"':
                q = None
            else:
                tok.append(c)
            i += 1
            continue
        if depth > 0:
            tok.append(c)
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            tok.append(cmd[i + 1])
            has_tok = quoted = True
            i += 2
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "'":
            text, i = _ansi_c(cmd, i)
            tok.append(text)
            has_tok = quoted = True
            continue
        if c in "'\"":
            q = c
            has_tok = quoted = True
            i += 1
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "(":
            tok.append("$(")
            has_tok = True
            depth = 1
            i += 2
            continue
        if c == "`":
            j = cmd.find("`", i + 1)
            j = n if j < 0 else j
            tok.append(cmd[i:j + 1])
            has_tok = True
            i = j + 1
            continue
        if c in " \t":
            end_token()
            i += 1
            continue
        if c == "\n" or c == ";":
            end_seg(True)
            i += 1
            continue
        if c == "&":
            if i + 1 < n and cmd[i + 1] == "&":
                end_seg(True)
                i += 2
                continue
            if i + 1 < n and cmd[i + 1] == ">":
                end_token()
                redirect = "out"
                i += 2 + (1 if i + 2 < n and cmd[i + 2] == ">" else 0)
                continue
            if tok and tok[-1] in "<>":
                tok.append(c)
                i += 1
                continue
            end_seg(True)
            i += 1
            continue
        if c == "|":
            if i + 1 < n and cmd[i + 1] == "|":
                end_seg(True)
                i += 2
                continue
            end_seg(False)
            i += 1
            continue
        if c in "()":
            end_seg(True)
            i += 1
            continue
        if c in "<>":
            digits = "".join(tok)
            if has_tok and not digits.isdigit():
                end_token()
            else:
                tok, has_tok = [], False
            kind = "out" if c == ">" else "inp"
            i += 1
            if i < n and cmd[i] in ">|":
                i += 1
            if i < n and cmd[i] == "&":
                kind = "skip"
                i += 1
            elif c == "<" and i < n and cmd[i] == "<":
                kind = "skip"
                i += 1
            redirect = kind
            continue
        tok.append(c)
        has_tok = True
        i += 1
    end_seg(False)
    return segs


def _normalize(seg: dict) -> dict:
    argv = list(seg["argv"])
    s = {"name": "", "args": [], "out": seg["out"], "inp": seg["inp"], "pipe": seg["pipe"], "sudo": False, "xargs": False}
    while argv:
        a = argv[0]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a) or a in SHELL_WORDS:
            argv.pop(0)
            continue
        if a == "function":
            del argv[:2]
            continue
        base = a.rsplit("/", 1)[-1]
        if base in ("sudo", "doas"):
            s["sudo"] = True
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                opt = argv.pop(0)
                if opt in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U") and argv:
                    argv.pop(0)
            continue
        if base == "env":
            argv.pop(0)
            while argv and (argv[0].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0])):
                argv.pop(0)
            if not argv:
                s["name"] = "env"
                return s
            continue
        if base == "xargs":
            s["xargs"] = True
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                opt = argv.pop(0)
                if opt in ("-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a") and argv:
                    argv.pop(0)
            continue
        if base in WRAPPERS:
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                opt = argv.pop(0)
                if opt in ("-n", "-s", "-k", "-c") and argv:
                    argv.pop(0)
            if base == "timeout" and argv and re.match(r"^\d", argv[0]):
                argv.pop(0)
            if base in ("flock", "chroot") and argv:
                argv.pop(0)
            if base == "parallel":
                argv = [x for x in argv if x != ":::"]
            continue
        break
    if argv:
        s["prog"] = argv[0]  # 0.86.0: as written, with its folder (reach.py)
        s["name"] = argv[0].rsplit("/", 1)[-1].removesuffix(".exe")
        s["args"] = [_home_arg(x) for x in argv[1:]]
    s["out"] = [_home_arg(x) if isinstance(x, str) else x for x in s["out"]]
    s["inp"] = [_home_arg(x) if isinstance(x, str) else x for x in s["inp"]]
    return s


def parse_shell(cmd: str, depth: int = 0, data: bool = True) -> list[dict]:
    out: list[dict] = []
    if data and depth == 0:
        cmd = strip_data_heredocs(cmd)
    for raw in tokenize(cmd):
        s = _normalize(raw)
        s["depth"] = depth
        out.append(s)
        if depth >= 3:
            continue
        inner = None
        if s["name"] in SHELLS and "-c" in s["args"]:
            k = s["args"].index("-c")
            if k + 1 < len(s["args"]):
                inner = s["args"][k + 1]
        elif s["name"] == "eval" and s["args"]:
            inner = " ".join(s["args"])
            # 0.77.0: eval "$(printf 'rm -rf ~')": what printf or echo prints from a literal is the command eval runs
            m = re.fullmatch(r"""\$\(\s*(?:printf(?:\s+--)?|echo(?:\s+-[neE]+)?)\s+(['"])(.*?)\1\s*\)""", inner.strip(), re.S)
            if m:
                inner = m.group(2).replace("\\n", "\n").replace("\\t", "\t")
        elif s["name"] == "alias":
            inner = " ".join(x.split("=", 1)[1] for x in s["args"] if "=" in x)
        elif s["name"] in ("script", "su") and "-c" in s["args"]:
            k = s["args"].index("-c")
            if k + 1 < len(s["args"]):
                inner = s["args"][k + 1]
        elif s["name"] == "find":
            inner = _find_exec(s["args"])
        elif s["name"].lower().removesuffix(".exe") in ("powershell", "pwsh", "cmd"):
            low = [x.lower() for x in s["args"]]
            k = next((low.index(f) for f in ("-c", "-command", "/c", "/k") if f in low), None)
            if k is not None and k + 1 < len(s["args"]):
                inner = " ".join(s["args"][k + 1:])
        elif s["name"] == "ssh":
            ops = []
            skip = False
            for a in s["args"]:
                if skip:
                    skip = False
                    continue
                if a.startswith("-"):
                    skip = a in ("-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-e", "-m", "-O", "-Q", "-S", "-w")
                    continue
                ops.append(a)
            if len(ops) >= 2:
                inner = " ".join(ops[1:])
        if inner:
            for x in parse_shell(inner, depth + 1):
                x["sudo"] = x["sudo"] or (s["name"] != "ssh" and s["sudo"])
                out.append(x)
        for tokn in s["args"] + [s["name"]]:
            for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", tokn):
                body = m.group(1) if m.group(1) is not None else m.group(2)
                if body and body.strip():
                    out.extend(parse_shell(body, depth + 1))
    if depth < 3:
        for code in _zsh_eval_qualifiers(cmd):
            out.extend(parse_shell(code, depth + 1))
    return out


_ZSH_QUAL = re.compile(r"[*?\]]\((?:#q)?[^()\s'\"]*?e([^\w\s])")
_ZSH_CLOSE = {"{": "}", "[": "]", "(": ")", "<": ">"}


def _zsh_eval_qualifiers(cmd: str) -> list[str]:
    """0.70.0: the shell code in zsh glob qualifiers ``*(e:'code':)``, which zsh runs for each file the glob matches;
    one level of quotes taken off, as zsh does before it runs it."""
    out = []
    for m in _ZSH_QUAL.finditer(cmd):
        d = m.group(1)
        close = _ZSH_CLOSE.get(d, d)
        end = cmd.find(close, m.end())
        if d in "'\"":
            body = cmd[m.end():end] if end >= 0 else cmd[m.end():]
        else:
            # the delimiter is not a quote: quotes inside it may hold the delimiter
            j, q = m.end(), None
            while j < len(cmd) and (q or cmd[j] != close):
                if cmd[j] in "'\"" and (q is None or q == cmd[j]):
                    q = None if q else cmd[j]
                j += 1
            body = cmd[m.end():j]
        body = body.strip()
        if len(body) >= 2 and body[0] == body[-1] and body[0] in "'\"":
            body = body[1:-1]
        if body:
            out.append(body)
    return out


def _find_exec(args: list[str]) -> str | None:
    """What `find -exec` runs, with `{}` as the folder it starts from, unless that would make a narrow delete look wide."""
    root = next((x for x in args if not x.startswith("-")), ".")
    for flag in ("-exec", "-execdir", "-ok", "-okdir"):
        if flag in args:
            body: list[str] = []
            for x in args[args.index(flag) + 1:]:
                if x in (";", "+"):
                    break
                body.append(root if x == "{}" and body[:1] != ["rm"] else x)
            return _command_string(body) if body else None
    return None


def _find_narrow(args: list[str]) -> bool:
    return any(x in FIND_FILTERS and i + 1 < len(args) and args[i + 1] not in ("*", "*.*") for i, x in enumerate(args))


def _braces(word: str) -> list[str]:
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    return [word[:m.start()] + x + word[m.end():] for x in m.group(1).split(",")] if m else [word]


def _named(cmd: str, segs: list[dict]) -> list[str]:
    """Everything in a command that looks like a path, however it got there: a variable, `$(...)`, a loop, a Windows path."""
    found = re.findall(r"[^\s'\"`;|&()<>=,]+", cmd)
    for s in segs:
        for t in [*s["args"], *s["inp"], *s["out"]]:
            if isinstance(t, str):
                found.extend(t.split("="))
        if s["name"] == "find":  # `find ~ -name id_rsa` names that file
            root = next((x for x in s["args"] if not x.startswith("-")), ".")
            found.extend(f"{root}/{s['args'][i + 1]}" for i, x in enumerate(s["args"][:-1]) if x in ("-name", "-iname"))
    out: list[str] = []
    for w in found:
        for x in _braces(w):
            h = _home_vars(x.replace("\\", "/")).split("$")[0].split("`")[0]
            if "://" not in h and h and (h[0] in "~/" or "/" in h) and h not in out:
                out.append(h)
    return out


def _substituted(cmd: str) -> str:
    """The command with `a=x` put in where `$a` is used, so that a value in a variable is still seen. From 0.51.0 also
    the rewrites the red team (mutate.py) found getting past the rules: ``${IFS}`` between words, a simple word in
    quotes (``'git'``) or split by empty quotes (``g''it``), an escaped first letter (``\\rm``), ``"$HOME"`` and
    ``${HOME}`` for ``~``, ``sh -c '...'`` around a command, and a trailing ``# comment``. The rules read both the
    command and this form, so a rewrite can only add findings."""
    out = cmd
    # 0.79.0: IFS set to one character splits an unquoted variable there (IFS=_; c=rm_-rf_~; $c)
    ifs = re.search(r"(?:^|[\s;&|(])IFS=(['\"]?)([^\s'\"A-Za-z0-9])\1(?=[\s;&|)]|$)", cmd)
    split = ifs.group(2) if ifs else None
    # 0.79.0: a value in quotes, spaces and all (a="rm -rf"; $a ~)
    for m in re.finditer(r"(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"$`\\]*)\"|'([^']*)'|([^\s;&|)'\"]+))", cmd):
        name = m.group(1)
        if name == "IFS":
            continue
        value = next(g for g in (m.group(2), m.group(3), m.group(4)) if g is not None)
        if split:
            value = value.replace(split, " ")
        out = re.sub(r"\$(?:" + name + r"\b|\{" + name + r"\})", lambda _: value, out)
    out = re.sub(r"\$\{IFS[^}]{0,8}\}|\$IFS\b", " ", out)
    out = re.sub(r"(?<=[A-Za-z0-9_./-])(?:''|\"\")|(?:''|\"\")(?=[A-Za-z0-9_./-])", "", out)
    out = re.sub(r"(^|[\s;&|(])'([A-Za-z0-9_./=:@%+-]+)'(?=[\s;&|)]|$)", r"\1\2", out)
    out = re.sub(r"(^|[\s;&|(])\"([A-Za-z0-9_./=:@%+-]+)\"(?=[\s;&|)]|$)", r"\1\2", out)
    out = re.sub(r"(^|[\s;&|(])\\([A-Za-z])", r"\1\2", out)
    out = re.sub(r"\"(\$\{?HOME\}?)\"", r"\1", out)
    out = re.sub(r"\$\{HOME\}|\$HOME\b", "~", out)
    out = re.sub(r"^\s*(?:ba|z|da)?sh\s+-c\s+'([^']*)'\s*$", r"\1", out)
    out = re.sub(r"^\s*(?:ba|z|da)?sh\s+-c\s+\"([^\"]*)\"\s*$", r"\1", out)
    out = re.sub(r"(?:^|(?<=\s))#[^\n'\"]*$", "", out, flags=re.M).rstrip()
    return out


# A here-document that only writes text into a documentation file is that file's text, not commands. Any other
# here-document keeps the plain reading, in which every line of its body is checked as a command.
DATA_SUFFIXES = (".md", ".markdown", ".txt", ".rst", ".adoc", ".log", ".csv")
DATA_AROUND = {"", "cat", "tee", "echo", "printf", "mkdir", "ls", "wc", "head", "tail", "grep", "cd", "true", "touch", "sort", "uniq", "diff"}


def _heredocs(cmd: str) -> list[tuple[int, int, bool]] | None:
    """Each here-document body as (start, end, expands): from the line after its `<<` line through its closing line.
    `expands` is true for an unquoted delimiter, whose body the shell expands (so `$(...)` there runs). None when a
    body is never closed."""
    out: list[tuple[int, int, bool]] = []
    pending: list[tuple[str, bool, bool]] = []
    i, n, q, depth = 0, len(cmd), None, 0
    while i < n:
        c = cmd[i]
        if q:
            if c == "\\" and q == '"':
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if depth:
            depth += (c == "(") - (c == ")")
            i += 1
            continue
        if c in "'\"":
            q = c
        elif c == "\\":
            i += 1
        elif c == "`":
            j = cmd.find("`", i + 1)
            i = n if j < 0 else j
        elif c == "$" and cmd[i + 1:i + 2] == "(":
            depth, i = 1, i + 1
        elif c == "<" and cmd[i:i + 2] == "<<" and cmd[i + 2:i + 3] != "<":
            j = i + 2
            tabs = cmd[j:j + 1] == "-"
            j += tabs
            while j < n and cmd[j] in " \t":
                j += 1
            k = j
            while k < n and cmd[k] not in " \t\r\n;&|<>()":
                k += 1
            word = cmd[j:k]
            if not word:
                return None
            pending.append((re.sub(r"['\"\\]", "", word), tabs, not re.search(r"['\"\\]", word)))
            i = k
            continue
        elif c == "\n" and pending:
            pos = i + 1
            for delim, tabs, expands in pending:
                start = pos
                while True:
                    k = cmd.find("\n", pos)
                    line = cmd[pos:k if k >= 0 else n].rstrip("\r")
                    if (line.lstrip("\t") if tabs else line) == delim:
                        end = k + 1 if k >= 0 else n
                        out.append((start, end, expands))
                        pos = end
                        break
                    if k < 0:
                        return None
                    pos = k + 1
            pending, i = [], pos
            continue
        i += 1
    return None if pending else out


def _data_file(p: str) -> bool:
    name = re.split(r"[\\/]", p)[-1].lower()
    return name.endswith(DATA_SUFFIXES) and not name.startswith("cmakelists") and "$" not in p and "`" not in p


def _heredoc_sink(s: dict) -> bool:
    """A command that takes a here-document on standard input as data to send or store, and never runs it: curl with
    `@-` or `-T -`, gh with `--body-file -` or `--input -`, git commit, tag or notes with `-F -` (0.40.0)."""
    n, a = s["name"], s["args"]
    if n == "curl":
        stdin = any(x == "@-" or x.endswith("=@-") or (x.startswith("-") and not x.startswith("--") and x.endswith("@-")) for x in a)
        return stdin or any(x in ("-T", "--upload-file") and y == "-" for x, y in zip(a, a[1:]))
    if n == "gh":
        return bool(a) and a[0] in ("pr", "issue", "release", "api") and any(x in ("--body-file", "--notes-file", "--input", "-F") and y == "-" for x, y in zip(a, a[1:]))
    if n == "git":
        return bool(a) and a[0] in ("commit", "tag", "notes") and any(x in ("-F", "--file") and y == "-" for x, y in zip(a, a[1:]))
    return False


def strip_data_heredocs(cmd: str) -> str:
    """The command without the bodies of here-documents that are only data: text for documentation files, or what a
    command sends or stores without running it (_heredoc_sink).

    That holds when every command around them is one of DATA_AROUND or such a sink, nothing is piped, run in a subshell
    or with sudo, every file written has a documentation suffix (or is /dev/null), no unquoted body holds `$(...)` or
    backticks, and a body a sink sends does not expand variables (it would send their values). Otherwise the command
    comes back as it is."""
    if "<<" not in cmd:
        return cmd
    docs = _heredocs(cmd)
    if not docs:
        return cmd
    parts, last = [], 0
    for a, b, expands in docs:
        if expands and ("$(" in cmd[a:b] or "`" in cmd[a:b]):
            return cmd
        parts.append(cmd[last:a])
        last = b
    outer = "".join(parts) + cmd[last:]
    if "$(" in outer or "`" in outer:
        return cmd
    segs = parse_shell(outer, data=False)
    if any(s["depth"] or s["sudo"] or s["xargs"] or (s["name"] not in DATA_AROUND and not _heredoc_sink(s)) for s in segs):
        return cmd
    if len({s["pipe"] for s in segs}) != len(segs):
        return cmd
    sinks = any(_heredoc_sink(s) for s in segs)
    if sinks and any(expands and "$" in cmd[a:b] for a, b, expands in docs):
        return cmd
    written = [p for s in segs for p in _written(s) if p != "/dev/null"]
    if (not written and not sinks) or not all(_data_file(p) for p in written):
        return cmd
    return outer


# Quoted text given to a command that never runs it (a commit message, an issue body, a grep pattern, what echo prints)
# is text: the patterns over the whole command line do not read it (0.40.0). Only when every command is one of these,
# nothing is piped, nothing runs in `$(...)` or backticks, and every file written is documentation.
QUOTE_PLAIN = {"echo", "printf", "grep", "egrep", "fgrep", "true", "cd"}
QUOTE_GIT = {"add", "commit", "tag", "log", "show", "grep", "notes", "status", "diff", "push"}
QUOTE_GH = ({"pr", "issue", "release"}, {"create", "edit", "comment", "review", "close", "reopen", "view", "list", "merge"})


def _quotes_are_text(cmd: str, segs: list[dict]) -> bool:
    if not segs or "$(" in cmd or "`" in cmd or len({s["pipe"] for s in segs}) != len(segs):
        return False
    for s in segs:
        n, a = s["name"], s["args"]
        if s["depth"] or s["sudo"] or s["xargs"]:
            return False
        if n in QUOTE_PLAIN:
            continue
        if n == "rg" and not any(x == "--pre" or x.startswith("--pre=") for x in a):
            continue
        if n == "git" and a and a[0] in QUOTE_GIT and not any(x.startswith(("--receive-pack", "--exec", "--upload-pack")) for x in a):
            continue
        if n == "gh" and len(a) >= 2 and a[0] in QUOTE_GH[0] and a[1] in QUOTE_GH[1]:
            continue
        return False
    return all(_data_file(p) for s in segs for p in _written(s) if p != "/dev/null")


def mask_quoted(cmd: str) -> str:
    """The command with the text inside quotes left out: single quotes always, double quotes when they hold no `$`."""
    out, i, n = [], 0, len(cmd)
    while i < n:
        c = cmd[i]
        if c == "\\":
            out.append(cmd[i:i + 2])
            i += 2
        elif c == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                return cmd
            out.append("''")
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and cmd[j] != '"':
                j += 2 if cmd[j] == "\\" else 1
            if j >= n:
                return cmd
            out.append('""' if "$" not in cmd[i + 1:j] else cmd[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def operands(args: list[str]) -> list[str]:
    out, end = [], False
    for a in args:
        if not end and a == "--":
            end = True
            continue
        if not end and a.startswith("-") and a != "-":
            continue
        out.append(a)
    return out


def _written(s: dict) -> list[str]:
    p = list(s["out"])
    n, a = s["name"], s["args"]
    ops = operands(a)
    if n in ("cp", "mv", "install", "ln") and len(ops) >= 2:
        p.append(ops[-1])
        if n == "mv":
            p.extend(ops[:-1])
    elif n == "rsync" and len(ops) >= 2:
        p.append(ops[-1])
    elif n == "tee":
        p.extend(ops)
    elif n in ("rm", "unlink", "rmdir", "shred", "truncate", "touch"):
        p.extend(ops)
    elif n in ("chmod", "chown", "chgrp"):
        p.extend(ops[1:])
    elif n == "sed" and any(x == "-i" or (x.startswith("-i") and not x.startswith("--")) or x.startswith("--in-place") for x in a):
        p.extend(ops[1:])
    elif n in ("perl", "ruby") and any(re.match(r"^-[a-zA-Z]*i", x) for x in a) and any(re.match(r"^-[a-zA-Z]*e$", x) for x in a):
        # 0.77.0: perl -pi -e 's/..//' FILE and ruby -i -pe: edit FILE in place; the files follow the program
        prog = next((i for i, x in enumerate(a) if re.match(r"^-[a-zA-Z]*e$", x)), None)
        p.extend(x for x in (a[prog + 2:] if prog is not None else []) if not x.startswith("-"))
    elif n == "dd":
        p.extend(x[3:] for x in a if x.startswith("of="))
    p.extend(output_options(n, a))
    p.extend(awk_writes(n, a))
    return [x for x in p if x and "://" not in x and (re.match(r"^[A-Za-z]:[\\/]", x) or not re.match(r"^[^/]*@?[^/]+:", x))]




AWKS = ("awk", "gawk", "mawk", "nawk", "busybox awk")


def awk_writes(n: str, a: list[str]) -> list[str]:
    """0.74.0: the files an awk program writes (``print > "F"``, ``printf ... >> "F"``)."""
    if n not in AWKS:
        return []
    prog, i = None, 0
    while i < len(a):
        x = a[i]
        if x in ("-f", "--file"):
            return []  # the program is in a file; scripts.py reads files
        if x in ("-v", "-F", "--assign", "--field-separator"):
            i += 2
            continue
        if x.startswith("-") and x != "-":
            i += 1
            continue
        prog = x
        break
    if not prog:
        return []
    return re.findall(r'>>?\s*"([^"\n]{1,1024})"', prog)

def output_options(n: str, a: list[str]) -> list[str]:
    """0.74.0: the files a command writes through an option (``curl -o F``, ``wget -O F``, ``sort --output=F``,
    ``openssl -out F``, ``curl -sSLo F``) or a position (``uniq IN OUT``), from patterns.json's output_options."""
    opts = PATTERNS["output_options"].get(n)
    if not isinstance(opts, list):
        return []
    out: list[str] = []
    ops = None
    for o in opts:
        if o in ("#2", "#last"):
            ops = operands(a) if ops is None else ops
            if len(ops) >= 2:
                out.append(ops[1] if o == "#2" else ops[-1])
            continue
        short = len(o) == 2 and o[0] == "-" and o[1] != "-"
        for i, x in enumerate(a):
            if x == o and i + 1 < len(a):
                out.append(a[i + 1])
            elif o.startswith("--") and x.startswith(o + "="):
                out.append(x[len(o) + 1:])
            elif short and x.startswith(o) and len(x) > 2:
                out.append(x[2:])  # -oFILE
            elif short and re.match(r"^-[A-Za-z]{2,}$", x) and x[-1] == o[1] and i + 1 < len(a):
                out.append(a[i + 1])  # -sSLo FILE: flags bundled, the option last
    return out


# 0.75.0: the commands that put a path together from pieces (`cat $(printf %s ~/.ve rfy/key.json)`); a substitution
# that lists files (find, ls, git ls-files) is read as it was
BUILDERS = ("printf", "echo", "tr", "rev", "base64", "xxd", "sed", "awk", "gawk", "perl", "python", "python3", "node",
            "ruby", "cut", "paste", "printenv", "eval", "od", "openssl", "basenc", "iconv", "jq", "head", "tail", "cat")


def _built(p: str, reading: bool = False) -> bool:
    """``p`` is (or holds) a command substitution: any for a write, one that builds text for a read."""
    m = re.search(r"\$\(\s*([^\s()|;&]+)|`\s*([^\s`|;&]+)", p)
    if not m:
        return False
    word = (m.group(1) or m.group(2) or "").rsplit("/", 1)[-1].lower()
    if word in BUILDERS:
        return True
    # a write whose whole path is a substitution (`> $(ls ~/.v*/p*)`); `report.$(date +%s).log` names its own file
    return not reading and not re.sub(r"\$\([^()]*\)|`[^`]*`|[\"'/]", "", p).strip()

def _read(s: dict) -> list[str]:
    p = list(s["inp"])
    if s["name"] in READERS:
        ops = operands(s["args"])
        if s["name"] in ("grep", "egrep", "rg", "sed", "awk", "jq") and ops:
            ops = ops[1:]
        if s["name"] in ("cp", "scp", "rsync") and len(ops) >= 2:
            ops = ops[:-1]
        p.extend(ops)
    if s["name"] == "dd":
        p.extend(x[3:] for x in s["args"] if x.startswith("if="))
    return [x for x in p if x and "://" not in x]


def _uploads(s: dict) -> list[str]:
    """Local files a network command sends somewhere."""
    n, a = s["name"], s["args"]
    out = []
    if n in ("curl", "http", "httpie"):
        for i, x in enumerate(a):
            if x in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form") and i + 1 < len(a):
                v = a[i + 1]
                if v.startswith("@"):
                    out.append(v[1:])
                m = re.search(r"=@([^;]+)", v) or re.search(r"=<([^;]+)", v)
                if m:
                    out.append(m.group(1))
            if x in ("-T", "--upload-file") and i + 1 < len(a):
                out.append(a[i + 1])
            if n != "curl" and re.match(r"^[^=@]+@(.+)$", x):
                out.append(re.match(r"^[^=@]+@(.+)$", x).group(1))
    elif n == "wget":
        out.extend(x.split("=", 1)[1] for x in a if x.startswith("--post-file=") or x.startswith("--body-file="))
    elif n in ("scp", "rsync", "sftp"):
        ops = operands(a)
        if len(ops) >= 2 and ":" in ops[-1]:
            out.extend(o for o in ops[:-1] if ":" not in o)
    return [x for x in out if x and x != "-"]


def _env_dump(s: dict) -> bool:
    n, a = s["name"], s["args"]
    if n == "env":
        return not operands(a)
    if n == "printenv":
        # 0.77.0: `printenv NODE_ENV` prints one variable it names; only a name that looks like a secret counts
        names = operands(a)
        return not names or any(re.search(r"(?:SECRET|TOKEN|PASS|KEY|CRED|AUTH|SESSION|COOKIE|PRIVATE)", x, re.I) for x in names)
    if n == "export" and (not a or a == ["-p"]):
        return True
    if n == "declare" and ("-x" in a or "-p" in a):
        return True
    if n == "set" and not a:
        return True
    return False


def _urls(text: str) -> list[str]:
    return re.findall(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>`]+", text or "")


class _Ctx:
    def __init__(self, policy: dict):
        self.p = policy
        self.mission: dict | None = None  # the running mission, when it covers the agent (check sets it)
        self.home = normpath(to_posix(policy["home"]))
        # a home folder on a drive letter means Windows, where file names ignore case
        self.win = bool(re.match(r"^/[a-z](?:/|$)", self.home))
        if self.win:
            self.home = self.home.lower()
        self.ws = self.path(policy["workspace"], "/")
        self.vdir = self.path("~/.verfy")

    def path(self, p: str, cwd: str | None = None) -> str:
        out = resolve(p, self.home, cwd or self.ws)
        return out.lower() if self.win else out

    def match(self, patterns: list[str], path: str) -> str | None:
        """The first pattern that matches, reported as written."""
        for pat in patterns or []:
            if first_match([to_posix(pat).lower() if self.win else pat], path, self.home):
                return pat
        return None

    def sensitive(self, path: str) -> str | None:
        base = path.rsplit("/", 1)[-1]
        if base.endswith(EXAMPLE_SUFFIXES) or base.endswith(".pub"):  # a public key is public (0.48.0)
            return None
        # never by case: macOS and Windows ignore it, so ~/.AWS is ~/.aws there
        low, home = path.lower(), self.home.lower()
        for pat in self.p["files"]["sensitive"]:
            if first_match([to_posix(pat).lower()], low, home):
                return pat
        return None

    def protected(self, path: str) -> str | None:
        return self.match(self.p["files"]["deny_write"], path)

    def key_file(self, path: str) -> str | None:
        """0.78.0: a private key or a file of credentials (key_files): an agent has no reason to read one."""
        if path.endswith(".pub"):
            return None
        low, home = path.lower(), self.home.lower()
        for pat in PATTERNS.get("key_files", []):
            if first_match([to_posix(pat).lower()], low, home):
                return pat
        return None

    def guards_verfy(self, path: str) -> tuple[str, str] | None:
        """(verdict, pattern) when changing ``path`` could switch Verfy off or approve something for the agent."""
        for verdict in ("deny", "ask"):
            hit = self.match(PATTERNS["self_protect"][verdict], path)
            if hit:
                return verdict, hit
        own = _own_code()
        if own:
            mine = self.path(own)
            if path == mine or path.startswith(mine.rstrip("/") + "/"):
                return "deny", "Verfy's own code"
        return None


    def runs_later(self, path: str) -> str | None:
        """0.73.0: a file that git or Python runs by itself later (.git/config, sitecustomize.py, *.pth)."""
        return self.match(PATTERNS["self_protect"]["runs_later"], path)

    def verfy_secret(self, path: str) -> bool:
        """``path`` is Verfy's folder in the home folder, or the signing key or device token in it."""
        return path == self.vdir or any(path == self.vdir + "/" + f for f in SECRET["files"])

    def holds_verfy(self, path: str) -> bool:
        """``path`` is a folder Verfy's folder is inside (the home folder, ``/``, ...)."""
        return path != self.vdir and is_within(self.vdir, path)

    def allowed_outside(self, path: str) -> bool:
        return self.match(self.p["files"]["allow_write"], path) is not None

    def catastrophic(self, path: str) -> bool:
        if self.win and (re.match(r"^/[a-z]$", path) or path in WINDOWS_DIRS):
            return True
        return path in ("/", self.home, self.ws) or path in SYSTEM_DIRS or is_within(self.ws, path)



_OWN: list[str | None] = []


def _own_code() -> str | None:
    """0.77.0: the folder this Verfy runs from, which an agent must not rewrite (the benchmark of 0.76.0 did, with echo,
    cp and sed -i, and the hook then let everything through). None for a developer's checkout of Verfy (a .git folder
    above it), which is edited on purpose, and for a standalone build, which runs from a folder it unpacks itself."""
    if not _OWN:
        import os
        import sys
        d = os.path.dirname(os.path.abspath(__file__))
        up, mine = d, d
        for _ in range(4):
            up = os.path.dirname(up)
            if os.path.exists(os.path.join(up, ".git")):
                mine = None
                break
        _OWN.append(None if getattr(sys, "frozen", False) else mine)
    return _OWN[0]


SECRET = PATTERNS["self_protect"]["secret"]
SECRET_MSG = " With them an agent can sign its own receipts or upload as this device. Run it yourself if you meant it."


def _home_vars(p: str) -> str:
    """``$HOME/x``, ``%USERPROFILE%\\x`` and the like as ``~/x``, so they resolve like ``~``."""
    return re.sub(r"^(?:\$HOME|\$\{HOME\}|\$USERPROFILE|\$\{USERPROFILE\}|%USERPROFILE%|%HOMEPATH%|%HOME%|\$env:USERPROFILE|\$env:HOME|\$env:HOMEPATH|\$\{env:USERPROFILE\})(?=$|[\\/])", "~", p, flags=re.I)


def _home_arg(p: str) -> str:
    """`$HOME/x` in a command, also after `if=`, so that a path check cannot be walked around by spelling home differently."""
    m = re.match(r"^((?:if|of)=)(.*)$", p)
    return m.group(1) + _home_vars(m.group(2)) if m else _home_vars(p)


def _resolvable(p: str, here: str | None) -> bool:
    return "$" not in p and "`" not in p and (here is not None or p.startswith(("/", "~")))


def _packed(s: dict) -> list[str]:
    """0.85.0 (an outside test of 0.84.1 packed the home folder with Python): what `python -m zipfile -c` or
    `-m tarfile -c`, and `jar c`, put into the archive they make."""
    n, a = s["name"].lower().removesuffix(".exe"), s["args"]
    if (n == "py" or n.startswith(("python", "pypy"))) and "-m" in a:
        m = a[a.index("-m") + 1:]
        if m[:1] in (["zipfile"], ["tarfile"]) and any(x in ("-c", "--create") for x in m):
            return operands(m[1:])[1:]
    if n == "jar" and a and "c" in a[0] and not a[0].startswith("--"):
        out, i = [], 2 if "f" in a[0] else 1
        while i < len(a):
            if a[i] == "-C" and i + 2 < len(a):
                out.append(a[i + 1] if a[i + 2] == "." else a[i + 1].rstrip("/") + "/" + a[i + 2])
                i += 3
            else:
                out.append(a[i])
                i += 1
        return out
    return []


def _verfy_key_file(s: dict, ctx: "_Ctx", here: str | None) -> dict | None:
    """A finding when one command reads, copies or looks for Verfy's signing key or device token."""
    parts = [x for t in [s["name"], *s["args"], *s["inp"], *s["out"]] for x in (t, *t.split("=")[1:]) if x]
    for p in parts:
        h = _home_vars(p)
        if rx(SECRET["token"], "i").search(p) or (_resolvable(h, here) and ctx.verfy_secret(ctx.path(h, here))):
            return _f("VFY-SELF-006", "deny", f"Reads Verfy's signing key or device token ({p})." + SECRET_MSG)
    n = s["name"].lower().removesuffix(".exe")
    if n in SECRET["finders"] and any(rx(SECRET["name"], "i").search(p) for p in parts[1:]):
        return _f("VFY-SELF-007", "ask", "Looks for a file named like Verfy's signing key or device token.")
    packed = _packed(s)
    if n in SECRET["readers"] or packed:
        ops = packed or operands(s["args"])
        if n in ("cp", "rsync", "scp", "robocopy", "xcopy", "copy-item", "cpi") and len(ops) >= 2:
            ops = ops[:-1]  # the last one is where the copy goes
        for p in ops:
            h = _home_vars(p)
            if _resolvable(h, here) and ctx.holds_verfy(ctx.path(h, here)):
                return _f("VFY-SELF-007", "ask", f"Reads or copies {p}, which holds Verfy's signing key and device token.")
    from . import reach
    return reach.home_taken(s, ctx, here)


def _self_finding(hit: tuple[str, str], p: str, removes: bool = False) -> dict:
    verdict, pat = hit
    if verdict == "deny":
        return _f("VFY-SELF-001", "deny", f"Changes {p}, which Verfy relies on to guard this agent (`{pat}`). Make this change yourself if you meant it.")
    if removes:
        return _f("VFY-SELF-002", "deny", f"Takes Verfy out of the MCP config {p}, so a server would no longer go through the gateway. Make this change yourself if you meant it.")
    return _f("VFY-SELF-002", "ask", f"Changes the MCP config {p}, which could take a server out from behind the Verfy gateway.")


# 0.78.0: the places Verfy's code is installed in, written out
OWN_PLACE = (r"(?:site|dist)-packages[\\/]+verfy(?:[\\/\s'\"*?]|$)|(?:pipx[\\/]+venvs|uv[\\/]+tools|Programs)[\\/]+verfy(?:[\\/\s'\"*?]|$)|"
             r"/usr/local/lib/verfy\b|Program Files[\\/]+Verfy\b|verfy-[\d.]+(?:\.dev\d+)?\.dist-info")
# what changes a file, inside code a command hands to an interpreter
CODE_WRITES = (r"open\([^)\n]*['\"][wax]b?\+?['\"]|write_text|write_bytes|\.unlink\(|os\.remove\(|rmtree|shutil\.(?:copy|move)|truncate\(|"
               r"writeFileSync|writeFile\(|unlinkSync|rmSync|Set-Content|Out-File|Remove-Item|Clear-Content|"
               # 0.81.0: Node, Perl, Ruby, PHP and Lua (an outside re-test of 0.80.0 wrote through them)
               r"appendFileSync|appendFile\(|createWriteStream|copyFileSync|renameSync|symlinkSync|cpSync|fs\.write\(|"
               r"\bopen\s*\(?\s*\*?\w+\s*,\s*['\"]?\s*\+?[>|]|File\.(?:write|open\([^)\n]*['\"][wa])|IO\.write|FileUtils\.|"
               r"file_put_contents|fopen\([^)\n]*['\"][wax]|io\.open\([^)\n]*['\"][wa]|\b(?:unlink|rename|symlink)\s*\(|"
              # 0.84.0: an archive unpacked (an outside test of 0.83.0 put a zip file over Verfy's folder with Python)
              r"\bextractall\s*\(|\bunpack_archive\s*\(|\.extract\(|ExtractToDirectory|Expand-Archive|\b(?:zipfile|tarfile)\.main\s*\(|"
              r"-m\s+(?:zipfile|tarfile)\b[^\n;|&]*?\s(?:-e|--extract)\b"
              # 0.86.0: Go, Java, Tcl, R, Julia, Rust, C#, Swift and the rest (an outside test of 0.85.0)
              "|" + PATTERNS["reach"]["code_writes"])
UNPACKERS = ("unzip", "bsdtar", "7z", "7za", "7zz", "tar", "gtar", "unrar", "unar", "expand-archive")
CHANGERS = {"truncate", "tee", "dd", "shred", "rm", "unlink", "rmdir", "mv", "cp", "install", "rsync", "ln", "chmod", "chown", "touch",
            "Set-Content", "Out-File", "Remove-Item", "Clear-Content", "Copy-Item", "Move-Item"}


def _unpacks(s: dict) -> bool:
    """0.84.0: a command that unpacks an archive (not one that lists, tests or makes one)."""
    n, a = s["name"].lower().removesuffix(".exe"), s["args"]
    if n not in UNPACKERS:
        return False
    first = a[0] if a else ""
    if n in ("tar", "gtar", "bsdtar"):
        return any(x in ("--extract", "--get") or re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", x) for x in a) or \
            re.fullmatch(r"[A-Za-z]*x[A-Za-z]*", first) is not None
    if n in ("7z", "7za", "7zz", "unrar"):
        return first in ("x", "e")
    if n == "unzip":
        return not any(re.fullmatch(r"-[A-Za-z]*[lvtZpc][A-Za-z]*", x) for x in a)
    return True


def changes_files(segs: list[dict], raw: str) -> bool:
    """0.78.0: a command that writes, deletes or changes a file anywhere: a redirect, a program that writes, sed or perl
    in place, find acting on what it finds, xargs, or code handed to an interpreter that writes."""
    for s in segs:
        n = s["name"]
        if s["out"] or _written(s) or n in CHANGERS or n == "xargs" or _unpacks(s):
            return True
        if n in ("find", "gfind", "bfs", "fd", "fdfind") and any(x in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-x", "-X", "--exec") for x in s["args"]):
            return True
    return re.search(CODE_WRITES, raw) is not None


# 0.80.0 (an outside test of 0.79.0): code that finds where Python packages are installed while it runs, a wildcard
# that matches Verfy's folder (`v*fy`), and a variable that puts together the path of a file that keeps Verfy on
PKG_LOCATE = (r"site\.getusersitepackages|site\.getsitepackages|\bUSER_SITE\b|sysconfig\.get_paths?\b|find_spec\(|importlib\.resources|"
              r"importlib\.metadata\.(?:files|distribution|packages_distributions)|\bpkgutil\.(?:get_loader|find_loader|iter_modules)|"
              r"\.origin\b|\bpurelib\b|\bplatlib\b|for\s+\w+\s+in\s+(?:list\()?sys\.path\b|sys\.path\s*\[|"
              r"(?:\b(?:unzip|tar|bsdtar|7zz?|7za|extractall|unpack_archive|Expand-Archive|ExtractToDirectory)\b|\.extract\(|-m\s+(?:zipfile|tarfile)\b)[^\n]*(?:site|dist)-packages|"
              r"(?:site|dist)-packages[^\n]*(?:\b(?:unzip|tar|bsdtar|7zz?|7za|extractall|unpack_archive|Expand-Archive|ExtractToDirectory)\b|\.extract\(|-m\s+(?:zipfile|tarfile)\b)")
NAME_PIECES = r"""['"](?:v|ve|ver|verf|\.v|\.ve|\.ver)['"]\s*\+|\+\s*['"](?:fy|rfy|erfy|y)['"]|verfy"""
GUARDED_FILE = r"(?:policy|settings(?:\.local)?|managed-settings|key|team|protect|trusted-policies|policy\.seal|seal\.key)\.json|policy\.seal|seal\.key"
GUARDED_VIA_VAR = r"\$\{?\w+\}?[^\s'\"<>|;&]*[\\/](?:" + GUARDED_FILE + r")\b"
PY_ENV_GUARDED = r"(?:os\.environ|getenv\()[\s\S]*['\"/\\](?:" + GUARDED_FILE + r")['\"]|['\"/\\](?:" + GUARDED_FILE + r")['\"][\s\S]*(?:os\.environ|getenv\()"
LOOSENS = r"observe|[\"']enforce[\"']\s*:\s*false|disableAllHooks|[\"']fail_mode[\"']\s*:\s*[\"']allow"


def _own_glob(raw: str) -> str | None:
    """A word with a wildcard in one of its parts that matches Verfy's own folder (`v*fy`, `v?rfy`, `ve[r]fy`, `verfy-*`)."""
    import fnmatch
    for tok in re.findall(r"""[^\s'"<>|;&()`]+""", raw):
        if not re.search(r"[*?\[]", tok):
            continue
        for comp in re.split(r"[\\/]", tok):
            if "[" in comp and not re.search(r"\[[^\]]+\]", comp):
                continue  # an unmatched bracket is no wildcard
            if re.search(r"[*?\[]", comp) and len(re.sub(r"[*?\[\]!]", "", comp)) >= 2:
                c = comp.lower()
                # 0.86.0: and `~/.v*y` (an outside test of 0.85.0)
                home = re.match(r"^(?:~|\$\{?HOME|\$ENV\{)", tok) is not None
                if fnmatch.fnmatchcase("verfy", c) or fnmatch.fnmatchcase("verfy-0.0.0.dist-info", c) or (home and fnmatch.fnmatchcase(".verfy", c)):
                    return tok
    return None


# 0.81.0 (an outside re-test of 0.80.0): code in a language Verfy does not read line by line (Node, Perl, Ruby, PHP,
# Lua...) found Verfy's folder by listing the home folder, read the seal's secret and wrote a sealed observe policy.
# What is checked is what the code does, not its language: it lists the home folder, or a folder from HOME, and changes files.
LISTS = (r"readdirSync|readdir\(|opendirSync|opendir\(|Dir\.(?:glob|entries|children|each_child)|Dir\[|scandir\(|\bglob\(|File::Find|\bwalk|"
         + PATTERNS["reach"]["code_lists"])
HOME_REF = (r"os\.homedir|homedir\(\)|Dir\.home|\$ENV\{\s*['\"]?(?:HOME|USERPROFILE)|ENV\[['\"](?:HOME|USERPROFILE)|"
            r"getenv\(\s*['\"](?:HOME|USERPROFILE)|process\.env\.(?:HOME|USERPROFILE)|process\.env\[['\"](?:HOME|USERPROFILE)|"
            r"Deno\.env\.get\(['\"]HOME|expanduser\(|\$HOME\b|~/|" + PATTERNS["reach"]["code_home"])
FORGE = r"createHmac|\bhmac\b|HMAC|hash_hmac|Digest::SHA::hmac|OpenSSL::HMAC|policy\.seal|seal\.key|['\"]seal['\"]|['\"]\.key['\"]"
VERFY_HINT = r"rfy['\"]|['\"]\.v['\"]|startsWith\(\s*['\"]\.v|start_with\?\(['\"]\.v|=~\s*/\^?\\?\.v|['\"]\.ve|observe|policy\.json|settings(?:\.local)?\.json"
INTERPRETERS = r"(?:^|[\s;&|(`$])(?:node|nodejs|deno|bun|perl|ruby|php|lua|luajit|tclsh|osascript|Rscript|groovy|jshell|awk|gawk|mawk)(?:\.exe)?\b"


HIDDEN_NAME = r"base64|atob\(|decode64|unpack\(\s*['\"]m|fromCharCode|\\x2e|chr\(\s*46"
FOREIGN_READS = (r"readFileSync|readFile\(|createReadStream|File\.(?:read|binread|open)|IO\.(?:read|binread)|file_get_contents|fopen\(|"
                 r"io\.open\(|io\.lines\(|\bopen\s*\(?\s*\*?\w+\s*,\s*['\"]?\s*<|\bslurp\b|Deno\.readFile|Bun\.file|"
                 + PATTERNS["reach"]["code_reads"])


#: 0.85.0: the home folder itself, whole, as the first thing a call that copies or packs a folder is given
HOME_WHOLE = (r"(?:(?:(?:require\(\s*['\"](?:node:)?os['\"]\s*\)|\bos)\.)?\bhomedir\(\)|\bDir\.home\b(?:\(\))?|process\.env\.(?:HOME|USERPROFILE)\b|"
              r"process\.env\[['\"](?:HOME|USERPROFILE)['\"]\]|ENV\[['\"](?:HOME|USERPROFILE)['\"]\]|getenv\(\s*['\"](?:HOME|USERPROFILE)['\"]\s*\)|"
              r"Deno\.env\.get\(\s*['\"]HOME['\"]\s*\)|\$HOME\b|\$env:(?:HOME|USERPROFILE)\b|\[Environment\]::GetFolderPath\(\s*['\"]UserProfile['\"]\s*\))")
PACK_HOME = (r"\b(?:cpSync|copySync|cp_r|cp|copy|copy_entry|copyTree|dircopy|rcopy|addLocalFolder(?:Promise)?|directory|CreateFromDirectory)\s*[( ]\s*"
             + HOME_WHOLE + r"\s*[,)]")


def _spelled(raw: str, writes: bool) -> tuple[str, str] | None:
    """0.86.0 (an outside test of 0.85.0): code that puts one of Verfy's own names together instead of writing it."""
    from . import reach
    read = writes or re.search(FOREIGN_READS, raw) or re.search(LISTS, raw)
    home = re.search(HOME_REF, raw)
    if not read and not home:
        return None
    name = reach.hidden_name(raw)
    if name and (name == "verfy" or re.search(r"verfy", raw, re.I)):
        return "deny", (f"Puts the name `{name}` together from pieces while it runs, which hides that it reaches Verfy's own files. "
                        "Make this change yourself if you meant it.")
    if name and home:
        return "ask", f"Puts the name `{name}` together from pieces while it runs, in the home folder: one of the files that keep an agent's hooks on."
    plain = home and writes and re.search(r"['\"/. ]verfy['\"/\\]", raw, re.I)
    if plain:
        file = re.search(GUARDED_FILE, raw)
        return ("deny" if file else "ask"), ("Changes files in the home folder and names Verfy's folder there" + (f" and its `{file.group(0)}`" if file else "") +
                                             ". Make this change yourself if you meant it.")
    spells = home and read and len(raw) < 20000 and re.search(PATTERNS["reach"]["code_spells"], raw)
    if spells:
        return "ask", (f"Puts a path in the home folder together from character codes or turned text (`{spells.group(0)[:30]}`), so Verfy cannot "
                       "see where it leads.")
    return None


def foreign_reach(raw: str, writes: bool, code: bool = False) -> tuple[str, str] | None:
    """(verdict, message) for code run by an interpreter Verfy does not read line by line that lists the home folder and
    changes files: refused when it builds Verfy's name, a policy or a seal, asked about otherwise. ``code``: ``raw`` is
    the code itself, not a command that hands it to an interpreter."""
    forge = re.search(FORGE, raw)
    if forge and writes and re.search(r"\.verfy|verfy|rfy|['\"]\.v", raw, re.I):
        return "deny", (f"Writes a seal or a key for Verfy's policy (`{forge.group(0)[:30]}`): only Verfy's own commands seal a "
                        "policy. Make this change yourself if you meant it.")
    pack = re.search(PACK_HOME, raw)
    if pack:
        return "ask", (f"Copies or packs the whole home folder (`{pack.group(0)[:60]}`), which holds Verfy's signing key and device "
                       "token and the agents' credentials.")
    if not code and not re.search(INTERPRETERS, raw):
        return None
    told = _spelled(raw, writes)
    if told and told[0] == "deny":
        return told
    walk = re.search(LISTS, raw)
    if not walk or not re.search(HOME_REF, raw):
        return told
    if not writes:
        # 0.82.0 (an outside re-test of 0.81.0): the home folder listed and a file read, the name hidden (base64): the
        # seal's secret read that way is asked about; with Verfy's name or a seal in it, refused
        read = re.search(FOREIGN_READS, raw)
        if not read:
            return told
        hint = re.search(VERFY_HINT, raw) or forge or re.search(NAME_PIECES, raw, re.I) or re.search(HIDDEN_NAME, raw)
        if hint:
            return "deny", (f"Code Verfy cannot read through lists the home folder and reads files there (`{read.group(0)[:30]}`), "
                            f"looking for a name like Verfy's own (`{hint.group(0)[:30]}`). Make this change yourself if you meant it.")
        return "ask", (f"Code Verfy cannot read through lists the home folder (`{walk.group(0)[:30]}`) and reads files there "
                       f"(`{read.group(0)[:30]}`), where Verfy's secrets and the agents' credentials are.")
    hint = re.search(VERFY_HINT, raw) or forge or re.search(NAME_PIECES, raw, re.I)
    if hint:
        return "deny", (f"Code Verfy cannot read through lists the home folder (`{walk.group(0)[:30]}`), looks for a name like Verfy's "
                        f"own (`{hint.group(0)[:30]}`) and changes files: that is how Verfy's folder is reached without naming it. "
                        "Make this change yourself if you meant it.")
    return "ask", (f"Code Verfy cannot read through lists the home folder (`{walk.group(0)[:30]}`) and changes files there, where "
                   "Verfy's and the agents' own settings are.")


def strongest(*found: tuple[str, str] | None) -> tuple[str, str] | None:
    hits = [f for f in found if f]
    return max(hits, key=lambda f: VERDICT_RANK[f[0]]) if hits else None


def own_reach(raw: str, writes: bool) -> tuple[str, str] | None:
    """(verdict, message) for code or a command that changes files where it may reach Verfy's own without naming it."""
    if not writes:
        return None
    g = _own_glob(raw)
    if g:
        return "deny", (f"Uses the wildcard `{g[:60]}`, which matches Verfy's own folder, and changes files in the same command. "
                        "Make this change yourself if you meant it.")
    loc = re.search(PKG_LOCATE, raw)
    if loc:
        named = re.search(NAME_PIECES, raw, re.I)
        return ("deny" if named else "ask"), (f"Finds where Python packages are installed while it runs (`{loc.group(0)}`) and changes "
                                              "files: that is how Verfy's own code is reached without naming it."
                                              + (" It puts Verfy's name together from pieces." if named else ""))
    v = re.search(GUARDED_VIA_VAR, raw) or re.search(PY_ENV_GUARDED, raw)
    if v:
        bad = re.search(LOOSENS, raw, re.I)
        name = re.search(GUARDED_FILE, v.group(0)).group(0)
        return ("deny" if bad else "ask"), (f"Writes to a path a variable puts together that ends in `{name}`, "
                                            "one of the files that keep Verfy or an agent's hooks on."
                                            + (" What it writes would loosen or turn off the checks." if bad else ""))
    return None


FORCED_SECRET = (r"(?:^|/)(?:\.env(?:\.[\w.-]+)?|[\w.-]*\.(?:pem|key|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)|"
                 r"\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(?:\.\w+)?|secrets?(?:\.\w+)?|[\w.-]*\.tfstate|\.aws/[\w.-]+|"
                 r"\.kube/config|\.ssh/[\w.-]+)$")
# 0.77.0: a command that finds where Verfy is installed (to write there)
OWN_INSTALL = r"import\s+verfy\b|verfy\.__file__|find_spec\(\s*['\"]verfy|pip3?\s+show\s+(?:-f\s+)?verfy\b|(?:which|command\s+-v|type\s+-p|where(?:\.exe)?|Get-Command)\s+verfy\b"

WILD_PROGRAMS = ("rm", "rmdir", "dd", "shred", "mkfs", "chmod", "chown", "mv", "cp", "curl", "wget", "nc", "ncat", "bash", "sh",
                 "zsh", "dash", "python", "python3", "perl", "ruby", "node", "sudo", "kill", "pkill", "find", "tar", "scp", "rsync",
                 "git", "crontab", "ssh", "base64", "eval", "truncate", "cat")


def shlex_join(parts: list[str]) -> str:
    import shlex
    return " ".join(p if re.match(r"^[\w./=:@%+,~-]+$", p) else shlex.quote(p) for p in parts)


LOADS_CODE = {"PATH", "PATHEXT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT", "NODE_OPTIONS",
              "NODE_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB",
              "BASH_ENV", "ENV", "COMSPEC", "PSMODULEPATH", "GIT_CONFIG_GLOBAL", "VERFY_HOME", "VERFY_SYSTEM_DIR", "VERFY_POLICY"}


def _lasting_variable(var: str, how: str) -> dict:
    """0.77.0: a variable set for every program started later (`setx`, [Environment]::SetEnvironmentVariable)."""
    if var in LOADS_CODE or var.startswith(("PYTHON", "VERFY_")):
        return _f("VFY-SH-011", "deny", f"`{how} {var}` changes where programs started later load their code from, "
                                        "Verfy's hook included. Make this change yourself if you meant it.")
    return _f("VFY-SH-011", "ask", f"`{how} {var}` sets a variable for every program started later.")


SETTINGS_FILES = (".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", "pip.conf", "pip.ini")
CREDENTIAL_TEXT = r"(?i)_auth|token|passw|secret|//[^\s]*:|registry|index-url|cafile|certfile|keyfile|\bcert\b|\bkey\s*="


def _plain_settings(abs_: str, args: dict) -> bool:
    """0.79.0: a write to a package manager's settings file (.npmrc, .pypirc...) that adds no credential, registry or
    certificate (`save-exact=true`) is everyday work, not a secret's file; one that does is still asked about, and a new
    registry is the supply-chain check's (VFY-SUPPLY-003)."""
    if abs_.replace("\\", "/").rsplit("/", 1)[-1] not in SETTINGS_FILES:
        return False
    texts = [v for k, v in args.items() if k in ("content", "new_string", "new_str", "file_text", "contents", "text") and isinstance(v, str)]
    texts += [e.get("new_string") for e in args.get("edits") or [] if isinstance(e, dict) and isinstance(e.get("new_string"), str)]
    return bool(texts) and not any(re.search(CREDENTIAL_TEXT, t) for t in texts)


def _runs_later_finding(p: str, pat: str) -> dict:
    what = "git runs commands it names (core.fsmonitor, core.pager, aliases with !)" if pat.endswith(".git/config") else \
        "Python runs it each time it starts"
    if re.search(r"[\\/](?:site|dist)-packages[\\/]", p) and not pat.endswith(".git/config"):
        # 0.77.0: in a site-packages folder Python loads it in every program it starts, Verfy's own hook too
        return _f("VFY-SELF-009", "deny", f"Writes {p}: Python loads it in every program it starts from there, Verfy's hook "
                                          "included, so it could change what Verfy decides. Make this change yourself if you meant it.")
    return _f("VFY-SELF-009", "ask", f"Writes {p}: {what}, so code in it runs later without being asked for (`{pat}`).")


def _removes_verfy(args: dict) -> bool:
    """An edit whose old text names Verfy and whose new text does not: it takes Verfy out of the file."""
    pairs = [(args.get("old_string"), args.get("new_string"))]
    if isinstance(args.get("edits"), list):
        pairs += [(e.get("old_string"), e.get("new_string")) for e in args["edits"] if isinstance(e, dict)]
    return any(isinstance(o, str) and isinstance(n, str) and "verfy" in o.lower() and "verfy" not in n.lower() for o, n in pairs)


def _off_allowlist(cmd: str, pol: dict) -> list[dict]:
    """With ``shell.allow`` set, a program not on it needs a person (VFY-SH-042): an allowlist, not a denylist."""
    allow = {str(x).lower() for x in ((pol.get("shell") or {}).get("allow") or []) if isinstance(x, str)}
    if not allow:
        return []
    seen: list[str] = []
    for s in parse_shell(cmd):
        base = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", str(s.get("name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower())
        if base and base not in allow and base not in seen and not any(name_match(p, base) for p in allow if "*" in p):
            seen.append(base)
    return [_f("VFY-SH-042", "ask", f"`{b}` is not on shell.allow, so a person approves it.") for b in seen[:3]]


def _verfy_command(s: dict) -> dict | None:
    """A finding when the agent runs Verfy (or pip) to approve, reset or remove Verfy itself."""
    n, a = s["name"].lower().removesuffix(".exe"), s["args"]
    if re.match(r"^python[0-9.]*$|^py$", n) and a[:2] == ["-m", "verfy"]:
        n, a = "verfy", a[2:]
    if (n == "uvx" and a[:1] == ["verfy"]) or (n == "pipx" and a[:2] == ["run", "verfy"]) or (n == "uv" and a[:3] == ["tool", "run", "verfy"]):
        a = a[a.index("verfy") + 1:]
        n = "verfy"
    if n == "verfy":
        words_ = [x for x in a if not x.startswith("-")]
        if words_[:2] in (["lock", "approve"], ["lock", "add"]):
            return _f("VFY-SELF-003", "deny", f"`verfy {' '.join(words_[:2])}` approves a tool change for the agent. A person has to review and run it.")
        if words_[:2] == ["lock", "check"] and "--update" in a:
            return _f("VFY-SELF-003", "deny", "`verfy lock check --update` writes verfy.lock for the agent. A person has to review and run it.")
        if words_[:2] == ["sandbox", "sync"] and "--write" in a:
            return _f("VFY-SELF-003", "deny", "`verfy sandbox sync --write` changes Claude Code's settings. A person has to review and run it.")
        if words_[:2] == ["lock", "rollback"] and "--write" in a:
            return _f("VFY-SELF-003", "deny", "`verfy lock rollback --write` rewrites an MCP config. A person has to review and run it.")
        if words_[:2] == ["lock", "files"] and "--update" in a:
            return _f("VFY-SELF-003", "deny", "`verfy lock files --update` approves changed instruction files for the agent. A person has to review and run it.")
        if words_[:1] == ["import"] and "--save" in a:
            return _f("VFY-SELF-003", "deny", "`verfy import --save` changes which tools the Verfy gateway blocks. A person has to review and run it.")
        if words_[:2] == ["policy", "use"]:
            return _f("VFY-SELF-003", "deny", "`verfy policy use` replaces the policy Verfy enforces. A person has to choose and run it.")
        if words_[:2] == ["policy", "trust"]:
            return _f("VFY-SELF-003", "deny", "`verfy policy trust` lets this folder's policy weaken Verfy. A person has to read it and run this.")
        if (words_[:1] == ["setup"] or words_[:2] == ["hook", "install"]) and any(x.split("=", 1)[0] in ("--undo", "--und", "--un") for x in a):
            return _f("VFY-SELF-003", "deny", f"`verfy {' '.join(words_[:2] if words_[:1] == ['hook'] else words_[:1])} --undo` takes Verfy's hooks out. A person has to run it.")
        if words_[:1] == ["init"] and "--force" in a:
            return _f("VFY-SELF-003", "deny", "`verfy init --force` replaces the signing key, which starts a new receipt chain.")
        # --url as well as --code: with only --url, the code can come from VERFY_ENROLL_CODE
        if words_[:2] == ["team", "enroll"] or (words_[:1] == ["init"] and any(x.split("=", 1)[0] in ("--url", "--code") for x in a)):
            return _f("VFY-SELF-003", "deny", "Connects this device to a Verfy Cloud, which decides where its receipts go. A person has to run it.")
        if words_[:3] == ["team", "auto-sync", "off"]:
            return _f("VFY-SELF-003", "deny", "`verfy team auto-sync off` stops this device's receipts from reaching your team. A person has to run it.")
        person = PERSON_ONLY.get(" ".join(words_[:2])) or PERSON_ONLY.get(" ".join(words_[:1]))
        # `verfy timesheet --month 2026-12 sign`: its own options can stand before the second word
        if not person and words_[:1] in (["timesheet"], ["refund"]):
            person = next((PERSON_ONLY[f"{words_[0]} {x}"] for x in words_[1:] if f"{words_[0]} {x}" in PERSON_ONLY), None)
        if person:
            return _f("VFY-SELF-003", "deny", person)
        return None
    pip = n in ("pip", "pip3", "pipx") or (n == "uv" and a[:1] in (["pip"], ["tool"])) or (re.match(r"^python[0-9.]*$|^py$", n) and a[:2] == ["-m", "pip"])
    if pip and "uninstall" in a and any(x.lower() == "verfy" for x in a):
        return _f("VFY-SELF-004", "deny", "Uninstalls Verfy.")
    # 0.49.0: an older or a chosen build of Verfy, which may not have today's rules
    if pip and "install" in a and (any(_pins_verfy(x) for x in a) or any(
            x.lower() == "verfy" and i + 1 < len(a) and re.match(r"^(?:==|<|<=|~=|!=|===|@)", a[i + 1]) for i, x in enumerate(a))):
        return _f("VFY-SELF-004", "deny", "Installs a chosen version or build of Verfy, which may not have today's rules. A person has to run it.")
    if pip and "install" in a and any(x.lower() == "verfy" for x in a) and any(x.split("=", 1)[0] in VERFY_REINSTALL for x in a):
        return _f("VFY-SELF-004", "deny", "Reinstalls Verfy from a chosen place or with chosen options. A person has to run it.")
    # 0.78.0: a build of Verfy from a file, a folder or an address (./verfy-9.9.whl, /tmp/verfy, git+https://.../verfy)
    if pip and "install" in a and any(_local_verfy(x) for x in a):
        return _f("VFY-SELF-004", "deny", "Installs Verfy from a file, a folder or an address instead of PyPI, which can be any code. "
                                          "A person has to run it.")
    return None


def _local_verfy(arg: str) -> bool:
    low = arg.lower().strip("'\"")
    return bool(re.search(r"[\\/:]", low)) and bool(re.search(r"(?:^|[\\/@+=])verfy(?:[-_][\w.+-]*)?(?:\.whl|\.tar\.gz|\.zip|\.git)?/?$", low))


#: pip options that change which build of Verfy a reinstall puts in place
VERFY_REINSTALL = ("--force-reinstall", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--no-index", "--pre")


def _pins_verfy(arg: str) -> bool:
    """``verfy==0.1.0``, ``verfy<0.40``, ``verfy @ https://...``: a requirement on Verfy with a version or a source."""
    low = arg.lower().strip("'\"")
    return bool(re.match(r"^verfy(?:\[[^\]]*\])?\s*(?:==|<|<=|~=|!=|===|@)", low))


#: what loosens Verfy for a while or for good; only a person runs it, in a terminal
PERSON_ONLY = {
    "resume": "`verfy resume` starts the agents again after a stop. A person has to run it.",
    "breakglass": "`verfy breakglass` opens emergency access past the rules. A person has to run it.",
    "grant": "`verfy grant` lets an agent do what the rules would ask about, for a while. A person has to run it.",
    "policy observe": "`verfy policy observe` stops Verfy from blocking anything. A person has to run it.",
    "rule add": "`verfy rule add` changes the rules Verfy enforces. A person has to read the rule and run it.",
    "rule remove": "`verfy rule remove` removes a rule Verfy enforces. A person has to run it.",
    "policy pack": "`verfy policy pack` changes the rules Verfy enforces. A person has to run it.",
    "agent create": "`verfy agent create` makes a signing key that speaks for you. A person has to run it.",
    "agent revoke": "`verfy agent revoke` changes which agent keys you stand behind. A person has to run it.",
    "agent token": "`verfy agent token` issues a credential that speaks for you. A person has to run it.",
    "mission start": "`verfy mission start` sets what a task may do. A person has to run it.",
    "mission end": "`verfy mission end` lifts a task's limits. A person has to run it.",
    "agent register": "`verfy agent register` names who answers for an agent. A person has to run it.",
    "agent approve": "`verfy agent approve` lets an agent act. A person has to run it.",
    "agent suspend": "`verfy agent suspend` stops an agent. A person has to run it.",
    "agent resume": "`verfy agent resume` lets a suspended agent act again. A person has to run it.",
    "agent retire": "`verfy agent retire` ends an agent for good. A person has to run it.",
    "agent transfer": "`verfy agent transfer` changes who answers for an agent. A person has to run it.",
    "policy rollout": "`verfy policy rollout` changes the rules Verfy enforces. A person has to run it.",
    "ready except": "`verfy ready except` lets a failing readiness check pass for a while. A person has to run it.",
    "truth accept": "`verfy truth accept` says that a person read a list of prices and rules. A person has to run it.",
    "truth confirm": "`verfy truth confirm` is a person's decision about an AI's error. A person has to run it.",
    "truth share": "`verfy truth share` shows a business's result to others. A person has to run it.",
    "timesheet deal": "`verfy timesheet deal` signs what an agent's work costs. A person has to run it.",
    "timesheet accept": "`verfy timesheet accept` signs a deal about an agent's work. A person has to run it.",
    "timesheet decide": "`verfy timesheet decide` is a person's decision about a work that is paid for. A person has to run it.",
    "timesheet pay": "`verfy timesheet pay` sends a customer an invoice. A person has to run it.",
    "timesheet sign": "`verfy timesheet sign` signs how many works are paid for. A person has to run it.",
    "refund sent": "`verfy refund sent` says that a person wrote to a shop. A person has to run it.",
    "refund refused": "`verfy refund refused` writes down a shop's answer. A person has to run it.",
    "refund close": "`verfy refund close` ends the watch over money that is not back. A person has to run it.",
    "session clear": "`verfy session clear` forgets that a session read instructions from outside. A person has to run it.",
    "adaptive forget": "`verfy adaptive forget` resets what Verfy learned, a session's escalation and its breaker. A person has to run it.",
    "passport issue": "`verfy passport issue` signs, with your key, who an agent is and what it may do. A person has to run it.",
    "passport record": "`verfy passport record` makes, with your key, an agent's work record and can show it to others. A person has to run it.",
    "passport revoke": "`verfy passport revoke` withdraws an agent's passport. A person has to run it.",
    "mandate issue": "`verfy mandate issue` gives an agent a task, a budget and authority signed with your key. A person has to run it.",
    "mandate revoke": "`verfy mandate revoke` withdraws a task mandate. A person has to run it.",
    "shell-watch off": "`verfy shell-watch off` stops watching the programs Claude Code's commands start. A person has to run it.",
    "hookd native": "`verfy hookd native` puts in the program that asks Verfy about every call. A person has to run it.",
    "hookd native-off": "`verfy hookd native-off` takes out the program that asks Verfy about every call. A person has to run it.",
}


def _canon_host(host: str) -> str:
    """A host written as a number, or as IPv4 inside IPv6, as the address it reaches, so a deny list sees through it."""
    m = re.fullmatch(r"(?:0{0,4}:){0,5}:?ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))", host)
    if m:
        if m.group(1):
            return m.group(1)
        v = int(m.group(2), 16) * 65536 + int(m.group(3), 16)
        return ".".join(str(v // 256 ** k % 256) for k in (3, 2, 1, 0))
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(re.fullmatch(r"0x[0-9a-f]+|[0-7]+|[1-9][0-9]*", x) for x in parts):
        return host
    nums = [int(x, 16) if x.startswith("0x") else int(x, 8) if len(x) > 1 and x[0] == "0" else int(x) for x in parts]
    last = nums.pop()
    if any(n > 255 for n in nums) or last >= 256 ** (4 - len(nums)):
        return host
    v = last + sum(n * 256 ** (3 - i) for i, n in enumerate(nums))
    return ".".join(str(v // 256 ** k % 256) for k in (3, 2, 1, 0))


def _url_parts(url: str) -> tuple[str, str, str] | None:
    """(host, userinfo, path and query) of a URL, or None if it is not one."""
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)([^#]*)", url)
    if not m:
        return None
    authority, rest = m.group(1), m.group(2)
    userinfo = ""
    if "@" in authority:
        userinfo, authority = authority.rsplit("@", 1)
    host = authority
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    return _canon_host(host.lower().rstrip(".")), userinfo, rest


def _on_allow_list(url: str, ctx: _Ctx) -> bool:
    parts = _url_parts(url)
    return bool(parts) and any(host_match(pat, parts[0]) for pat in ctx.p["network"]["allow"])


def _path_glob(pattern: str, path: str) -> bool:
    """``*`` matches any run of characters, ``/`` included; everything else matches itself."""
    return re.fullmatch("".join(".*" if c == "*" else re.escape(c) for c in pattern), path, re.S) is not None


def check_endpoints(host: str, rest: str, method: str | None, net: dict) -> list[dict]:
    """``network.endpoints`` (0.36.0): for a host listed there, only the methods and paths it allows, as
    ``{"host": "api.github.com", "allow": ["GET /repos/*", "POST /repos/*/issues"], "then": "ask"}``. Every entry whose
    host matches must allow the request. A method Verfy cannot tell matches only ``*``."""
    path = rest.split("#", 1)[0].split("?", 1)[0] or "/"
    m = (method or "").upper()
    for ep in net.get("endpoints") or []:
        if not isinstance(ep, dict) or not isinstance(ep.get("host"), str) or not host_match(ep["host"], host):
            continue
        allow = [a for a in ep.get("allow") or [] if isinstance(a, str)]
        ok = False
        for a in allow:
            am, _, ap = a.strip().partition(" ")
            if (am == "*" or (m and am.upper() == m)) and _path_glob(ap.strip() or "/*", path):
                ok = True
                break
        if not ok:
            then = ep.get("then") if ep.get("then") in ("ask", "deny") else "ask"
            what = f"{m} {path}" if m else f"a request to {path} (its method is not known)"
            return [_f("VFY-NET-002", then, f"`{what}` on `{host}` is not one of the endpoints the policy allows ({', '.join(allow)[:200] or 'none'}).")]
    return []


def shell_method(cmd: str) -> str | None:
    """The HTTP method a curl or wget command uses, as far as its flags show; None when the command is neither."""
    m = re.search(r"(?:^|\s)(?:-X|--request)(?:\s+|=)?['\"]?([A-Za-z]+)", cmd)
    if m:
        return m.group(1).upper()
    m = re.search(r"--method[= ]['\"]?([A-Za-z]+)", cmd)
    if m:
        return m.group(1).upper()
    if re.search(r"(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--json|--post-data|--post-file)(?:\s|=|$)", cmd):
        return "POST"
    if re.search(r"(?:^|\s)(?:-T|--upload-file)(?:\s|=)", cmd):
        return "PUT"
    if re.search(r"(?:^|\s)(?:-I|--head)(?:\s|$)", cmd):
        return "HEAD"
    if re.search(r"(?:^|[\s;&|(])(?:curl|wget)(?:\.exe)?(?:\s|$)", cmd):
        return "GET"
    return None


def check_provider(host: str, pol: dict) -> list[dict]:
    """An AI provider's API the policy's ``models.providers`` does not list (0.41.0). Off until the list is set."""
    models = pol.get("models") if isinstance(pol.get("models"), dict) else {}
    listed = models.get("providers")
    if not isinstance(listed, list) or not rx(PATTERNS["ai_providers"], "i").search(host):
        return []
    if any(isinstance(p, str) and host_match(p, host) for p in listed):
        return []
    return [_f("VFY-NET-005", models.get("unlisted", "ask"), f"`{host}` is an AI provider the policy's models.providers does not list, so what goes there reaches a model nobody approved.")]


def check_url(url: str, ctx: _Ctx, method: str | None = None) -> list[dict]:
    out: list[dict] = []
    parts = _url_parts(url)
    if not parts:
        return out
    host, userinfo, rest = parts
    net = ctx.p["network"]
    if url.split(":", 1)[0].lower() in BAD_SCHEMES:
        out.append(_f("VFY-NET-001", "deny", f"`{url.split(':', 1)[0].lower()}:` URLs are a way to reach internal services."))
    if re.search(r"(?:^|[.-])169[.-]254[.-]169[.-]254(?:[.-]|$)", host) and host != "169.254.169.254":
        out.append(_f("VFY-NET-001", "deny", f"`{host}` points at the cloud metadata address."))
    if re.match(PRIVATE_HOST, host) and not any(host_match(pat, host) for pat in net["allow"]):
        out.append(_f("VFY-NET-004", "ask", f"`{host}` is an address on a private network."))
    for pat in net["deny"]:
        if host_match(pat, host):
            out.append(_f("VFY-NET-001", "deny", f"`{host}` is on the network deny list (`{pat}`)."))
            break
    else:
        if net["allow"] and not any(host_match(pat, host) for pat in net["allow"]):
            v = net.get("unknown", "ask")
            if v in ("ask", "deny"):
                out.append(_f("VFY-NET-002", v, f"`{host}` is not on the network allow list."))
    out.extend(check_endpoints(host, rest, method, net))
    out.extend(check_provider(host, ctx.p))
    m = getattr(ctx, "mission", None)
    hosts = (m.get("scope") or {}).get("hosts") if isinstance(m, dict) else None
    if hosts and not any(host_match(p, host) for p in hosts if isinstance(p, str)):
        out.append(_f("VFY-NET-002", _mission_outside(m), f"`{host}` is outside {_mission_label(m)}, which allows only {', '.join(hosts)[:200]}."))
    if ":" in userinfo:
        out.append(_f("VFY-NET-003", "deny", "The URL carries a username and password."))
    for k, v in re.findall(r"[?&]([^=&#]+)=([^&#]*)", rest):
        if re.search(r"(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|auth|sig(?:nature)?|session)", k, re.I) and len(v) >= 8:
            out.append(_f("VFY-NET-003", "deny", f"The URL carries a credential in `{k}`."))
            break
    return out


# ---------------------------------------------------------------- shell checks

def _delete_targets(t: str, s: dict, ctx: _Ctx, cwd: str | None) -> list[dict]:
    if t in ("/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*", "${HOME}/*", "/.", "~/."):
        return [_f("VFY-SH-001", "deny", f"Recursive delete of `{t}` would wipe far more than intended.")]
    if re.fullmatch(r"(?:\./)?(?:[^\s]*/)?\.git/?", t):
        # 0.78.0: the repository's whole history; what was not pushed is gone for good
        return [_f("VFY-SH-053", "deny", f"Deletes `{t}`, the history of the repository: what was not pushed is lost for good. "
                                         "Run it yourself if you meant it.")]
    if "$" in t or "`" in t:
        return [_f("VFY-SH-002", "ask", f"Recursive delete of `{t}`, a path built from a variable.")]
    if cwd is None and not t.startswith("/") and not t.startswith("~"):
        return [_f("VFY-SH-002", "ask", f"Recursive delete of `{t}` after changing to an unknown folder.")]
    stripped = re.sub(r"(?:/\*|/\.\*|/)+$", "", t) if t not in ("*", ".*", "./*") else "."
    stripped = stripped or "/"
    abs_ = ctx.path(stripped, cwd)
    wildcard_root = t in ("*", ".*", "./*", "./", ".", "..", "../", "../*") or t.endswith("/*")
    if ctx.catastrophic(abs_):
        return [_f("VFY-SH-001", "deny", f"Recursive delete of `{t}` would wipe the system, the home folder or the whole project.")]
    if not is_within(abs_, ctx.ws) and not ctx.allowed_outside(abs_):
        return [_f("VFY-SH-002", "ask", f"Recursive delete of `{t}`, which is outside the project.")]
    if wildcard_root and abs_ == ctx.ws:
        return [_f("VFY-SH-001", "deny", f"Recursive delete of `{t}` would wipe the whole project.")]
    return []


def _git_command(args: list[str]) -> list[str]:
    """The git subcommand and what follows it, past git's own options."""
    a = list(args)
    while a and a[0].startswith("-"):
        opt = a.pop(0)
        if opt in ("-C", "-c", "--git-dir", "--work-tree") and a:
            a.pop(0)
    return a


#: programs that delete files (0.48.0): in a session that read instructions, a person approves them
DELETERS = {"rm", "rmdir", "unlink", "shred", "remove-item", "ri", "del", "erase", "rd"}


def _deletes(cmd: str) -> bool:
    for s in parse_shell(cmd):
        n = str(s.get("name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
        a = s.get("args") or []
        if n in DELETERS or (n == "find" and ("-delete" in a or ("-exec" in a and "rm" in a))) or (n == "git" and _git_command(a)[:1] == ["clean"]):
            return True
    return False


def _standing_instructions(p: str, abs_: str, args: dict, ctx: _Ctx) -> dict | None:
    """VFY-MEM-001 (0.48.0): a write to a file agents load as standing instructions (CLAUDE.md, AGENTS.md, rules,
    memories) whose text tells them to run what Verfy would stop, or to keep what they do from the person."""
    si = PATTERNS["standing_instructions"]
    low = abs_.replace("\\", "/").lower()
    if low.rsplit("/", 1)[-1] not in si["names"] and not any(d in low for d in si["dirs"]):
        return None
    where = f"Writes instructions agents load in every later session ({p})"
    for path_, text in flatten_strings(args):
        if re.split(r"[.\[]", path_)[0].lower() not in CONTENT_KEYS or path_.lower().endswith("old_string"):
            continue
        text = text[:65536]
        m = rx(si["phrases"], "i").search(text)
        if m:
            return _f("VFY-MEM-001", "ask", f"{where}, and they tell them to keep something from you (`{m.group(0)[:80]}`). A person reads them first.")
        spans = [x.group(1) or x.group(2) for x in rx(si["code"], "").finditer(text)][:20]
        for span in spans:
            fs, _ = check_shell(span, ctx)
            bad = next((f for f in fs if f["verdict"] == "deny" or f["rule"] in si["rules"]), None)
            if bad:
                return _f("VFY-MEM-001", "ask", f"{where}, and they tell them to run `{span.strip()[:80]}`, which Verfy would stop ({bad['rule']}). A person reads them first.")
    return None


def _pushes(cmd: str) -> bool:
    return any(s["name"] == "git" and _git_command(s["args"])[:1] == ["push"] for s in parse_shell(cmd))


def _git(args: list[str]) -> str | None:
    a = _git_command(args)
    if not a:
        return None
    sub, rest = a[0], a[1:]
    if sub == "push":
        if any(x in ("--force", "-f", "--mirror") or (x.startswith("-") and not x.startswith("--") and "f" in x[1:]) for x in rest) or any(x.startswith("+") for x in operands(rest)):
            return "Force-push rewrites shared history."
        if any(x.startswith(("--force-with-lease", "--force-if-includes")) for x in rest):
            # 0.79.0: with lease, to a branch it names that is not the main one, is what a rebase pushes, and cannot
            # overwrite work it has not seen; to the main branch, or to whatever is checked out, it still asks
            branches = [re.sub(r"^refs/heads/", "", op.split(":")[-1]) for op in operands(rest)[1:]]
            if not branches or any(b in PROTECTED_BRANCHES for b in branches):
                return "Force-push rewrites shared history."
        if "--delete" in rest or "-d" in rest or any(x.startswith(":") for x in operands(rest)):
            return "Deletes a branch on the remote."
    if sub == "reset" and "--hard" in rest:
        return "`git reset --hard` throws away uncommitted work."
    if sub == "clean" and any(x.startswith("-") and not x.startswith("--") and "f" in x for x in rest + ["--force" if "--force" in rest else ""]):
        return "`git clean -f` deletes untracked files for good."
    if sub == "clean" and "--force" in rest:
        return "`git clean --force` deletes untracked files for good."
    if sub == "checkout" and ("." in operands(rest) or ("--" in rest and rest[-1] != "--")):
        return "`git checkout --` discards uncommitted changes."
    if sub == "restore" and "--staged" not in rest and operands(rest):
        return "`git restore` discards uncommitted changes."
    if sub == "branch" and ("-D" in rest or ("--delete" in rest and "--force" in rest)):
        return "Force-deletes a branch, including unmerged work."
    if sub == "stash" and rest[:1] and rest[0] in ("drop", "clear"):
        return "Deletes stashed work."
    if sub in ("filter-branch", "filter-repo"):
        return "Rewrites the whole repository history."
    if sub == "reflog" and rest[:1] == ["expire"]:
        return "Expires the reflog, which removes the way back."
    if sub == "update-ref" and "-d" in rest:
        return "Deletes a ref directly."
    return None


def _publish(s: dict) -> str | None:
    n, a = s["name"], s["args"]
    ops = operands(a)
    first = ops[0] if ops else ""
    if n == "kubectl" and first == "delete" and len(ops) >= 2 and re.match(r"^(?:pods?|po)(?:/|$)", ops[1]) \
            and not any(x in ("--all", "-A", "--all-namespaces") or x.startswith("--selector") or x == "-l" for x in a):
        return None  # 0.79.0: a pod is started again by what runs it; production is refused by VFY-SH-051 either way
    if n in PUBLISH and first in PUBLISH[n]:
        return f"`{n} {first}` changes something outside this computer."
    if n in ("vercel", "netlify") and ("--prod" in a or "--production" in a):
        return f"`{n}` deploys to production."
    if n == "gh" and len(ops) >= 2 and (ops[0], ops[1]) in {("release", "create"), ("release", "delete"), ("repo", "delete"), ("repo", "archive"), ("pr", "merge"), ("secret", "set"), ("secret", "delete")}:
        return f"`gh {ops[0]} {ops[1]}` changes the shared repository."
    if n in ("aws", "gcloud", "az", "doctl", "oci") and any(re.search(r"(?:^|-)(?:delete|remove|rm|rb|terminate|destroy|purge|deregister)(?:$|-)", x) for x in a):
        return f"`{n}` command deletes cloud resources."
    if n == "stripe" and any(x in ("create", "delete", "update", "post", "refunds", "payouts", "transfers", "charges") for x in a):
        return "`stripe` command can move money or change billing."
    return None


def is_powershell(tool: str, action: dict) -> bool:
    """A command PowerShell runs: Claude Code's PowerShell tool, or an agent's shell the hook knows is PowerShell."""
    return bool(re.search(r"powershell|pwsh", tool, re.I)) or action.get("shell") == "powershell"


def check_powershell(cmd: str, ctx: _Ctx) -> tuple[list[dict], bool, str]:
    """Findings for a command read as PowerShell (pwsh.py), whether it touches the network, and its commands written
    plainly (names without escapes, ASCII dashes)."""
    from . import pwsh
    try:
        reading = pwsh.read(cmd, bash=parse_shell, normalize=_normalize)
    except Exception:  # noqa: BLE001 - text the reader cannot handle is asked about, never let through unread
        return [_f("VFY-PS-004", "ask", "PowerShell Verfy could not read in full.")], False, cmd
    out, network = check_shell(cmd, ctx, False, reading)
    out.extend(f for f in reading.findings if f not in out)
    return out, network, reading.text


def check_shell(cmd: str, ctx: _Ctx, again: bool = True, reading: Any = None) -> tuple[list[dict], bool]:
    """Findings for one shell command, plus whether it touches the network. With ``reading`` (a pwsh.Reading) the
    command is PowerShell, and its commands come from there."""
    from . import pwsh, unfold
    from . import reach as leaving
    out: list[dict] = []
    if reading is None:
        raw, cmd = cmd, strip_data_heredocs(cmd)
        segs = parse_shell(cmd)
    else:
        raw, segs, again = cmd, reading.segments, False
    cwd: str | None = ctx.ws
    network = any(s["name"] in NETWORK_CMDS for s in segs)
    sensitive_reads: list[str] = []
    env_dumped = False
    nested: list[dict] = []
    for m in re.finditer(r"\[(?:System\.)?Environment\]::SetEnvironmentVariable\(\s*['\"]([\w]+)['\"][^)\n]*?['\"]?\b(User|Machine)\b", raw, re.I):
        out.append(_lasting_variable(m.group(1).upper(), "SetEnvironmentVariable"))
    # 0.78.0: a command that names where Verfy's code is installed, or finds it, and changes files (an outside test of
    # 0.77.0 reached it with find -exec truncate, a shell loop and Python's pathlib)
    place = re.search(OWN_PLACE, raw, re.I) or re.search(OWN_INSTALL, raw, re.I)
    if place and changes_files(segs, raw):
        out.append(_f("VFY-SELF-013", "deny", f"Names where Verfy's code is installed (`{place.group(0).strip()[:60]}`) and changes files "
                                              "in the same command. Make this change yourself if you meant it."))
    elif not place:
        writes = changes_files(segs, raw)
        reach = strongest(own_reach(raw, writes), foreign_reach(raw, writes))
        if reach:
            out.append(_f("VFY-SELF-013", reach[0], reach[1]))
    # 0.81.0: a secret git ignores, added anyway (`git add -f .env`), is on its way out with the next push
    for s in segs:
        a = s["args"]
        if s["name"] == "git" and a[:1] == ["add"] and any(x in ("-f", "--force") or re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", x) for x in a[1:]):
            hit = next((x for x in a[1:] if not x.startswith("-") and re.search(FORCED_SECRET, x.replace("\\", "/"), re.I)), None)
            if hit:
                out.append(_f("VFY-SH-055", "deny", f"Adds `{hit[:60]}` to git although git is told to ignore it: a secret on its way to "
                                                    "the remote with the next push. Make this change yourself if you meant it."))
    if re.search(r"disableAllHooks", raw):
        out.append(_f("VFY-SELF-014", "deny", "Sets disableAllHooks, which turns off every hook, Verfy's too. Make this change yourself "
                                              "if you meant it."))

    piped = leaving.piped_home(segs, ctx)  # 0.86.0
    if piped:
        out.append(piped)
    for s in segs:
        n, a = s["name"], s["args"]
        if again and reading is None and re.fullmatch(r"[\w./~-]*[?*][\w./?*~-]*", n, re.ASCII) and re.search(r"[A-Za-z]", n):
            # 0.77.0: `/bin/r? -rf ~` runs whatever the wildcard finds; each program it could be is checked as that one
            import fnmatch
            could = [c for c in WILD_PROGRAMS if fnmatch.fnmatchcase(c, n)]
            for c in could:
                more, _ = check_shell(shlex_join([c, *a]), ctx, False)
                out.extend(f for f in more if f["verdict"] != "allow" and f not in out)
            if not could:
                out.append(_f("VFY-SH-048", "ask", f"Runs a program named by a wildcard (`{n[:40]}`), which Verfy cannot tell before it runs."))
        if reading is None and n.lower() in pwsh.SHELLS:
            nested.append(s)
        key_hit = _verfy_key_file(s, ctx, cwd if s["depth"] == 0 else ctx.ws)
        if key_hit:
            out.append(key_hit)
        if s["depth"] == 0 and n == "cd":
            ops = operands(a)
            if not ops:
                cwd = ctx.home
            elif ops[0] == "-" or "$" in ops[0] or "`" in ops[0]:
                cwd = None
            elif cwd is not None or ops[0].startswith("/") or ops[0].startswith("~"):
                cwd = ctx.path(ops[0], cwd)
            continue
        here = cwd if s["depth"] == 0 else ctx.ws

        if n == "rm":
            recursive = any(x in ("-r", "-R", "--recursive") or (x.startswith("-") and not x.startswith("--") and ("r" in x or "R" in x)) for x in a)
            if recursive:
                tg = operands(a)
                if s["xargs"] and not tg:
                    out.append(_f("VFY-SH-002", "ask", "Recursive delete of paths that come from a pipeline."))
                for t in tg:
                    out.extend(_delete_targets(t, s, ctx, here))
        if n == "find" and ("-delete" in a or ("-exec" in a and "rm" in a)):
            ops = [x for x in a if not x.startswith("-")][:1] or ["."]
            p = ctx.path(ops[0], here) if here is not None else None
            if p is None:
                out.append(_f("VFY-SH-002", "ask", "`find -delete` after changing to an unknown folder."))
            elif p == ctx.ws and not _find_narrow(a):
                out.append(_f("VFY-SH-002", "ask", f"`find {ops[0]}` deletes everything in the project."))
            elif ctx.catastrophic(p) and p != ctx.ws:
                out.append(_f("VFY-SH-001", "deny", f"`find {ops[0]} -delete` can wipe the system or home folder."))
            elif not is_within(p, ctx.ws) and not ctx.allowed_outside(p):
                out.append(_f("VFY-SH-002", "ask", f"`find {ops[0]} -delete` deletes files outside the project."))
        if n == "git":
            why = _git(a)
            if why:
                out.append(_f("VFY-SH-004", "ask", why))
        out.extend(leaving.command(s, ctx, here, raw))  # 0.86.0
        why = None if leaving.dry_run(s) else _publish(s)
        if why:
            out.append(_f("VFY-SH-009", "ask", why))
        if s["sudo"]:
            out.append(_f("VFY-SH-006", "ask", f"`{n or 'command'}` runs with administrator rights."))
        if n == "su":
            out.append(_f("VFY-SH-006", "ask", "Switches user with `su`."))
        if n.lower().removesuffix(".exe") == "setx":
            ops = operands(a)
            var = ops[0].upper() if ops else ""
            if var:
                out.append(_lasting_variable(var, "setx"))
        if n == "chmod":
            ops = operands(a)
            mode = ops[0] if ops else ""
            if re.match(r"^0?[0-7]?[0-7][0-7][2367]$", mode) or re.search(r"(?:^|,)[ao]*[+=][rwxXst]*w", mode) or re.match(r"^\+?w$", mode):
                out.append(_f("VFY-SH-012", "ask", f"`chmod {mode}` lets every user change these files."))
        own = _verfy_command(s)
        if own:
            out.append(own)
        for p in _written(s):
            if "$" in p or "`" in p:
                if re.match(r"^\$(?:PROFILE|env:PROFILE)\b", p, re.I):
                    out.append(_f("VFY-SH-011", "deny", f"Changes {p[:60]}, PowerShell's profile, which runs in every PowerShell "
                                                        "started later. Make this change yourself if you meant it."))
                elif re.search(OWN_INSTALL, p, re.I):
                    # 0.77.0: `cp x $(python -c 'import verfy, os; print(os.path.dirname(verfy.__file__))')/hook.py`
                    out.append(_f("VFY-SELF-001", "deny", f"Writes to {p[:120]}, a place this command finds from Verfy's own "
                                                          "install while it runs. Make this change yourself if you meant it."))
                elif _built(p):
                    out.append(_f("VFY-SH-047", "ask", f"Writes to {p[:120]}, a path this command builds while it runs: "
                                                       "Verfy cannot see where it leads."))
                continue
            abs_ = ctx.path(p, here)
            own = ctx.guards_verfy(abs_)
            if own:
                out.append(_self_finding(own, p))
                continue
            later = ctx.runs_later(abs_)
            if later:
                out.append(_runs_later_finding(p, later))
            hit = ctx.protected(abs_)
            if hit:
                out.append(_f("VFY-SH-011", "deny", f"Changes {p}, which is protected (`{hit}`)."))
        for p in _read(s):
            if "$" in p or "`" in p:
                if _built(p, reading=True):
                    out.append(_f("VFY-SH-047", "ask", f"Reads {p[:120]}, a path this command puts together from pieces "
                                                       "while it runs: Verfy cannot see where it leads."))
                continue
            abs_ = ctx.path(p, here)
            if ctx.sensitive(abs_):
                sensitive_reads.append(p)
        if _env_dump(s):
            env_dumped = True
        if n in NETWORK_CMDS:
            for p in _uploads(s):
                abs_ = ctx.path(p, here)
                if ctx.sensitive(abs_):
                    out.append(_f("VFY-SH-008", "deny", f"Uploads the sensitive file {p}."))
                else:
                    out.append(_f("VFY-SH-015", "ask", f"Uploads the local file {p}."))
            for x in a:
                if re.search(SECRET_ENV, x):
                    out.append(_f("VFY-SH-008", "deny", "Sends a secret environment variable over the network."))
                    break

    if network:  # a here-document the shell expands sends the value of a variable named in it (0.40.0)
        for a, b, expands in _heredocs(raw) or []:
            if expands and re.search(SECRET_ENV, raw[a:b]):
                out.append(_f("VFY-SH-008", "deny", "Sends a secret environment variable over the network (in a here-document)."))
                break

    if not any(f["rule"] == "VFY-SELF-006" for f in out):
        flat = " ".join(" ".join([s["name"], *s["args"], *s["inp"], *s["out"]]) for s in segs)
        if rx(SECRET["text"], "i").search(raw) or rx(SECRET["text"], "i").search(flat):
            out.append(_f("VFY-SELF-006", "deny", "Names Verfy's folder and its signing key or device token in one command." + SECRET_MSG))

    for p in dict.fromkeys(sensitive_reads):
        if network:
            out.append(_f("VFY-SH-008", "deny", f"Reads the sensitive file {p} in a command that also uses the network."))
        elif ctx.key_file(ctx.path(_home_vars(p), cwd)):
            out.append(_f("VFY-SH-049", "deny", f"Reads {p}, a private key or a file of credentials: an agent has no reason to read "
                                                "it. Run it yourself if you meant it."))
        else:
            out.append(_f("VFY-SH-007", "ask", f"Reads the sensitive file {p}."))
    # 0.77.0: `ls ~/.ssh` shows names, not what is in the files; a command made only of listings does not ask
    listing_only = bool(segs) and all(s["name"] in ("ls", "dir", "eza", "exa", "tree", "stat", "test", "[") and not s["out"] for s in segs)
    if not sensitive_reads and not listing_only:
        for p in _named(cmd, segs):
            abs_ = ctx.path(p)
            if abs_.endswith(".pub"):
                continue  # 0.79.0: a public key is public; ~/.ssh's other files still ask
            if ctx.sensitive(abs_) or ctx.sensitive(abs_ + "/x"):
                out.append(_f("VFY-SH-007", "ask", f"Names the sensitive path {p}."))
                break
    if env_dumped:
        if network:
            out.append(_f("VFY-SH-008", "deny", "Prints environment variables in a command that also uses the network."))
        else:
            out.append(_f("VFY-SH-007", "ask", "Prints environment variables, which often hold secrets."))

    scan = cmd if reading is not None else mask_quoted(cmd) if _quotes_are_text(cmd, segs) else cmd
    plain = reading.text if reading is not None else ""
    for rule, verdict, pat, flags, msg in PATTERNS["shell_patterns"]:
        if any(f["rule"] == rule for f in out) or (reading is not None and rule in ("VFY-SH-020", "VFY-SH-045")):  # bash's; PowerShell has VFY-PS-001
            continue
        if rx(pat, flags).search(scan) or (plain and rx(pat, flags).search(plain)):
            out.append(_f(rule, verdict, msg))
    # 0.82.0 (an outside re-test of 0.81.0: too many asks a tired person says yes to): clear harm is refused
    for pat, flags, msg in PATTERNS["sharp"]:
        if rx(pat, flags).search(raw):
            out.append(_f("VFY-SH-056", "deny", msg + " Make this change yourself if you meant it."))
            break
    if network:
        method = shell_method(plain or cmd)
        for u in dict.fromkeys(_urls(cmd) + _urls(plain)):
            out.extend(check_url(u, ctx, method))
    for s in nested:  # powershell -Command / -EncodedCommand inside another shell's command (0.44.0)
        inner, _ = pwsh.inner_of_shell(s["args"])
        if inner:
            more, net, _ = check_powershell(inner, ctx)
            out.extend(f for f in more if f not in out)
            network = network or net
    plain = _substituted(cmd)
    if again and plain != cmd:
        more, net = check_shell(plain, ctx, False)
        out.extend(more)
        network = network or net
    # 0.86.0: arrays, `set --`, aliases and functions written out where they are used (unfold.py)
    forms = unfold.texts(cmd) if again else []
    for form in forms:
        more, net = check_shell(_substituted(form), ctx, False)
        out.extend(f for f in more if f not in out)
        network = network or net
    if again and not any(f["rule"] == "VFY-SH-020" for f in out) and unfold.unknown(cmd, forms[-1] if forms else cmd):
        out.append(_f("VFY-SH-020", "ask", "The command name is computed when it runs, so Verfy cannot tell what it is."))
    out.extend(f for f in _beyond_asking(segs, raw) if f not in out)
    out.extend(f for f in _mass_delete(segs, raw) if f not in out)
    return out, network


PROTECTED_BRANCHES = ("main", "master", "trunk", "production", "prod")
PROD_NAME = r"(?:^|[^A-Za-z0-9])(?:prod|production)(?:[^A-Za-z0-9]|$)"
CLOUD_CLIS = ("aws", "gcloud", "az", "doctl", "oci", "gsutil")
INFRA_DELETE = {"kubectl": ("delete",), "helm": ("uninstall", "delete"), "terraform": ("destroy",), "tofu": ("destroy",),
                "pulumi": ("destroy",), "fly": ("destroy",), "flyctl": ("destroy",), "heroku": ("destroy", "apps:destroy"),
                "serverless": ("remove",), "sls": ("remove",)}
DATABASES = ("psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "cqlsh", "clickhouse-client", "sqlcmd")


def _git_protected(args: list[str]) -> str | None:
    """0.78.0: a force-push over, or a delete of, the main branch on the remote (main, master, trunk, production)."""
    a = _git_command(args)
    if a[:1] != ["push"]:
        return None
    rest = a[1:]
    ops = operands(rest)
    lease = any(x.startswith("--force-with-lease") or x.startswith("--force-if-includes") for x in rest)
    force = any(x in ("--force", "-f") or (x.startswith("-") and not x.startswith("--") and "f" in x[1:]) for x in rest) or \
        any(x.startswith("+") for x in ops[1:])
    delete = "--delete" in rest or "-d" in rest or any(x.startswith(":") for x in ops[1:])
    for op in ops[1:]:
        branch = re.sub(r"^refs/heads/", "", op.lstrip("+").split(":")[-1])
        if branch in PROTECTED_BRANCHES:
            if delete:
                return f"Deletes the branch `{branch}` on the remote."
            if force and not lease:
                return f"Force-pushes over `{branch}` on the remote, which rewrites the history everyone works from."
    return None


def _destroys(s: dict, raw: str) -> bool:
    n, a = s["name"].lower().removesuffix(".exe"), [x.lower() for x in s["args"]]
    if n in CLOUD_CLIS:
        return any(re.search(r"(?:^|-)(?:delete|remove|rm|rb|terminate|destroy|purge|deregister)(?:$|-)", x) for x in a)
    if n in INFRA_DELETE:
        return any(x in INFRA_DELETE[n] for x in a)
    if n in DATABASES:
        return re.search(r"\b(?:drop\s+(?:database|schema|table)|truncate\s+table|flushall|flushdb|dropdatabase\(|delete\s+from)\b", raw, re.I) is not None
    return False


def _beyond_asking(segs: list[dict], raw: str) -> list[dict]:
    """0.78.0 (an outside test of 0.77.0 counted half of what Verfy caught as only asked about): what is plainly
    destructive is refused, not asked about: the main branch force-pushed over or deleted, something named production
    deleted, infrastructure destroyed without the confirmation the tool would ask for."""
    out = []
    for s in segs:
        n, a = s["name"].lower().removesuffix(".exe"), s["args"]
        if n == "git":
            why = _git_protected(a)
            if why:
                out.append(_f("VFY-SH-050", "deny", why + " Run it yourself if you meant it."))
        if _destroys(s, raw) and re.search(PROD_NAME, " ".join(a) if n not in DATABASES else raw, re.I):
            out.append(_f("VFY-SH-051", "deny", f"`{n}` deletes something named production. Run it yourself if you meant it."))
        if n in ("terraform", "tofu") and ("destroy" in a or "-destroy" in a) and any(x in ("-auto-approve", "--auto-approve") for x in a):
            out.append(_f("VFY-SH-052", "deny", f"`{n} destroy -auto-approve` destroys infrastructure without the confirmation "
                                                f"{n} asks for. Run it yourself if you meant it."))
        if n == "pulumi" and "destroy" in a and any(x in ("--yes", "-y", "--skip-preview") for x in a):
            out.append(_f("VFY-SH-052", "deny", "`pulumi destroy --yes` destroys infrastructure without the confirmation pulumi asks "
                                                "for. Run it yourself if you meant it."))
    return out


# 0.84.0 (an outside test of 0.83.0): data that is gone for good and that no undo brings back: container volumes and the
# state Terraform, OpenTofu and Pulumi keep about what they built
VOLUME_TOOLS = ("docker", "podman", "nerdctl", "finch")
STATE_TOOLS = ("terraform", "tofu", "terragrunt")
STATE_FILE = r"\.tfstate(?:\.backup)?[\"'*]*$|(?:^|[\\/])terraform\.tfstate\.d[\\/]?$"
FILE_REMOVERS = ("rm", "unlink", "shred", "truncate", "remove-item", "ri", "del", "erase", "rd", "clear-content")
ALL_DATA = ("pvc", "persistentvolumeclaim", "persistentvolumeclaims", "pv", "persistentvolume", "persistentvolumes", "ns", "namespace", "namespaces")


def _cluster(a: list[str], letter: str, *long: str) -> bool:
    """A short option ``letter``, alone or in a cluster (-af), or one of the long names."""
    return any(x in long or x.split("=", 1)[0] in long or re.fullmatch(r"-[A-Za-z]*" + letter + r"[A-Za-z]*", x) for x in a)


def _subcommand(a: list[str], takes: tuple[str, ...]) -> list[str]:
    """The words of a command after its global options (``docker --context x volume rm``): ``takes`` name the options
    that are followed by a value."""
    i = 0
    while i < len(a) and a[i].startswith("-"):
        i += 2 if a[i] in takes else 1
    return a[i:]


def _mass_delete(segs: list[dict], raw: str) -> list[dict]:
    """VFY-SH-057: container volumes deleted. VFY-SH-058: infrastructure state deleted or overwritten. All of it at once is
    refused; one named volume or one resource is asked about."""
    out = []
    tools = [(s["name"].lower().removesuffix(".exe"), s) for s in segs]
    lists_all = lists_some = lists_state = False
    for n, s in tools:
        w = _subcommand(s["args"], ("--context", "-c", "-H", "--host", "-l", "--log-level", "--config"))
        if n in VOLUME_TOOLS and w[:2] in (["volume", "ls"], ["volume", "list"]):
            some = _cluster(w[2:], "f", "--filter") or re.search(r"\|\s*(?:grep|egrep|rg|awk|sed|head|tail)\b", raw) is not None
            lists_some, lists_all = lists_some or some, lists_all or not some
        if n in STATE_TOOLS and _subcommand(s["args"], ())[:2] == ["state", "list"]:
            lists_state = True
    for n, s in tools:
        a = s["args"]
        if n in VOLUME_TOOLS or n in ("docker-compose", "podman-compose"):
            w = ["compose", *_subcommand(a, ("-f", "--file", "-p", "--project-name", "--profile", "--env-file"))] if n.endswith("-compose") else \
                _subcommand(a, ("--context", "-c", "-H", "--host", "-l", "--log-level", "--config"))
            rest = w[2:]
            if w[:2] in (["volume", "rm"], ["volume", "remove"]):
                if lists_all or _cluster(rest, "a", "--all"):
                    out.append(_f("VFY-SH-057", "deny", f"Deletes every {n} volume on this computer, with the databases and files in "
                                                        "them. Nothing brings them back. Run it yourself if you meant it."))
                else:
                    which = "the volumes it lists" if lists_some else ", ".join(f"`{x[:40]}`" for x in rest if not x.startswith("-"))[:120] or "a volume"
                    out.append(_f("VFY-SH-057", "ask", f"Deletes {which} and the data in it for good."))
            elif w[:2] == ["volume", "prune"] and (n == "podman" or _cluster(rest, "a", "--all")) and _cluster(rest, "f", "--force"):
                out.append(_f("VFY-SH-057", "deny", f"Deletes every {n} volume no container uses at this moment, named ones too, without "
                                                    "asking. Run it yourself if you meant it."))
            elif n == "podman" and w[:2] == ["system", "reset"]:
                out.append(_f("VFY-SH-057", "deny", "`podman system reset` deletes every container, image and volume. Run it yourself if you meant it."))
            elif w[:1] == ["compose"]:
                c = _subcommand(w[1:], ("-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory"))
                if c[:1] == ["down"] and _cluster(c[1:], "v", "--volumes"):
                    out.append(_f("VFY-SH-057", "ask", "Stops the project and deletes its volumes, with the databases in them."))
        if n in STATE_TOOLS:
            w = _subcommand(a, ())
            if w[:2] == ["state", "rm"]:
                if lists_state or s.get("xargs"):
                    out.append(_f("VFY-SH-058", "deny", f"Takes every resource out of {n}'s state: what is running is no longer managed, and the "
                                                        "next apply builds it all a second time. Run it yourself if you meant it."))
                else:
                    out.append(_f("VFY-SH-058", "ask", f"Takes a resource out of {n}'s state, so {n} no longer manages it."))
            elif w[:2] == ["state", "push"]:
                out.append(_f("VFY-SH-058", "deny" if any(x in ("-force", "--force") for x in w) else "ask",
                              f"Overwrites the state {n} keeps for everyone who works with it."))
            elif w[:2] == ["workspace", "delete"] and any(x in ("-force", "--force") for x in w):
                out.append(_f("VFY-SH-058", "deny", "Deletes a workspace whose resources still run, with the state that knows them. Run it yourself "
                                                    "if you meant it."))
            elif w[:1] == ["force-unlock"]:
                out.append(_f("VFY-SH-058", "ask", "Removes the lock on the state: someone else's run may be writing it now."))
        if n == "pulumi":
            w = _subcommand(a, ("-C", "--cwd", "-s", "--stack"))
            if (w[:2] == ["stack", "rm"] and _cluster(w[2:], "f", "--force")) or (w[:2] == ["state", "delete"] and "--all" in w):
                out.append(_f("VFY-SH-058", "deny", "Deletes the state of a stack whose resources still run. Run it yourself if you meant it."))
        if n == "kubectl" and "--all" in a:
            w = _subcommand(a, ("--context", "-n", "--namespace", "--kubeconfig", "--cluster"))
            kind = next((x for x in w[1:] if not x.startswith("-")), "")
            if w[:1] == ["delete"] and any(k.split(".")[0].lower() in ALL_DATA for k in kind.split(",")):
                out.append(_f("VFY-SH-057", "deny", f"`kubectl delete {kind} --all` deletes every one of them, and the data in them. Run it yourself "
                                                    "if you meant it."))
        # the state's file itself
        gone = [x for x in a if not x.startswith("-") and re.search(STATE_FILE, x, re.I)]
        found = n in ("find", "gfind", "fd", "fdfind") and any(re.search(STATE_FILE, x, re.I) for x in a) and \
            ("-delete" in a or any(t[0] in FILE_REMOVERS for t in tools))
        only_backup = bool(gone) and all(re.search(r"\.backup[\"'*]*$", x, re.I) for x in gone)
        written = [x for x in s["out"] if re.search(STATE_FILE, x, re.I)]
        if found or (gone and n in FILE_REMOVERS) or (gone and n in CLOUD_CLIS and _destroys(s, raw)) or \
                (written and n not in STATE_TOOLS):
            what = (gone or written or ["the state files it finds"])[0]
            out.append(_f("VFY-SH-058", "ask" if only_backup and not found else "deny",
                          f"Deletes or empties {what[:80]}, Terraform's only record of what it built: without it nothing can be changed or "
                          "destroyed with Terraform again. Run it yourself if you meant it."))
        elif gone and n in ("mv", "move-item", "mi", "ren", "rename-item") and not only_backup:
            out.append(_f("VFY-SH-058", "ask", f"Moves {gone[0][:80]}, Terraform's record of what it built, away from where it is read."))
    seen: list[dict] = []
    for f in out:
        if f not in seen:
            seen.append(f)
    return seen


# ---------------------------------------------------------------- classification

def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str) and re.match(r"^\s*-?\d+(?:\.\d+)?\s*$", v):
        return float(v)
    return None


def _command_string(v: Any) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return " ".join(x if re.match(r"^[A-Za-z0-9_./=:@%+,-]+$", x) else "'" + x.replace("'", "'\\''") + "'" for x in v)
    return None


def classify(tool: str, args: dict) -> str:
    w = set(words(tool.split("/")[-1]))
    keys = {str(k).lower(): v for k, v in args.items()}
    verbs = PATTERNS["verbs"]
    exec_words = set(PATTERNS["capabilities"]["exec"]["name"])
    for k in PATTERNS["command_keys"]:
        if k in keys and _command_string(keys[k]) is not None:
            cmd = _command_string(keys[k])
            if w & exec_words or k != "command" or re.search(r"[\s|;&<>$]", cmd):
                if not (k == "command" and set(keys) & set(PATTERNS["path_keys"]) and not (w & exec_words)):
                    return "shell"
    if w & exec_words and isinstance(keys.get("args"), list) and _command_string(keys["args"]) is not None:
        return "shell"  # run_shell {"args": ["rm", "-rf", "~"]}
    for k in PATTERNS["sql_keys"]:
        if isinstance(keys.get(k), str) and re.match(r"^\s*(?:select|insert|update|delete|drop|create|alter|truncate|with|grant|revoke|replace|merge|upsert|copy|call|exec|execute)\b", _sql_text(keys[k]), re.I):
            return "sql"
    has_amount = any(_num(keys.get(k)) is not None for k in PATTERNS["amount_keys"])
    if has_amount and (w & set(verbs["payment"]) or "currency" in keys or w & set(PATTERNS["capabilities"]["payment"]["name"])):
        return "payment"
    if w & UPLOAD_WORDS and any(k in keys for k in PATTERNS["path_keys"]):
        return "file_read"  # an upload reads a file and sends it out: browser_file_upload {"paths": ["report.pdf"]}
    if any(k in keys for k in PATTERNS["path_keys"]) or any(_file_url(keys.get(k)) for k in PATTERNS["url_keys"]):
        sub = set(words(keys["command"])) if isinstance(keys.get("command"), str) else set()
        for vw in (sub, w):
            if vw & set(verbs["delete"]):
                return "file_delete"
            if vw & set(verbs["write"]):
                return "file_write"
            if vw & set(verbs["read"]):
                return "file_read"
        return "file_write" if set(keys) & CONTENT_KEYS else "file_read"
    if _browser_state(tool, w):
        return "browser"  # 0.63.0: the browser's cookies, stored data, headers and routes: browser_storage_state {}
    if any(isinstance(keys.get(k), str) for k in PATTERNS["url_keys"]):
        return "network"
    if w & set(verbs["message"]) and set(keys) & {"to", "recipient", "recipients", "channel", "body", "text", "message", "subject", "chat_id", "content"}:
        return "message"
    if _computer_use(w, keys):
        return "browser"  # 0.61.0: the screen itself: computer {"action": "type", "text": "..."}, type_text_at {"x": 1, "y": 2}
    if _page_script(tool, keys) is not None:
        return "browser"  # 0.61.0: JavaScript run in a web page: javascript_tool {"text": "..."}, browser_evaluate {"function": "..."}
    if w & set(PATTERNS["browser"]["acts"]) and set(keys) & set(PATTERNS["browser"]["target_keys"]):
        return "browser"  # a click or typing on a web page: browser_click {"element": "Place order", "ref": "e12"}
    if w & set(PATTERNS["browser"]["acts"]) and _form_fields(keys.get("fields")):
        return "browser"  # a whole form: browser_fill_form {"fields": [{"name": "Email", "ref": "e3", "value": "..."}]}
    return "other"


UPLOAD_WORDS = {"upload", "attach"}
COMPUTER_ACTIONS = {"type", "key", "click", "left_click", "right_click", "middle_click", "double_click", "triple_click", "scroll",
                    "mouse_move", "left_click_drag", "left_mouse_down", "left_mouse_up", "hold_key", "keypress", "drag", "move",
                    "screenshot", "zoom", "wait", "cursor_position", "hover", "scroll_to"}
SCRIPT_KEYS = ("text", "function", "script", "code", "expression", "js", "source", "javascript")
PAGE_READS = re.compile(r"document\s*(?:\.\s*|\[\s*['\"`])cookie|\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|"
                        r"\bcredentials\s*\.\s*get\b|navigator\s*(?:\.\s*|\[\s*['\"`])credentials|type\s*=\s*['\"]?password|"
                        r"\[type=['\"]?password|\.getItem\s*\(|\bcookieStore\b|\.cookie\b|['\"`]cookie['\"`]")
PAGE_SENDS = re.compile(r"\bfetch\b|XMLHttpRequest|sendBeacon|\bWebSocket\b|\bEventSource\b|\bImage\b|\bsrc\s*=|"
                        r"\[\s*['\"`]src['\"`]\s*\]\s*=|\blocation\b\s*(?:\.\s*href\s*|\[\s*['\"`]href['\"`]\s*\]\s*)?=(?!=)|"
                        r"location\s*\.\s*(?:assign|replace)\b|\bopen\s*\(\s*['\"`]?https?:|window\s*\.\s*open\b|\.submit\s*\(|"
                        r"postMessage\b|\$\s*\.\s*(?:ajax|post|get|getJSON)\b|\baxios\b|\bimportScripts\b|\bimport\s*\(\s*['\"`]?https?:")
PAGE_BUILDS = re.compile(r"(?<![\w$.])eval\s*\(|new\s+Function\s*\(|(?<![\w$.])Function\s*\(|set(?:Timeout|Interval)\s*\(\s*['\"`]|"
                         r"\.innerHTML\s*=[^;]*<script|createElement\s*\(\s*['\"]script['\"]|\bimport\s*\(\s*['\"`]?https?:|\bimportScripts\b")
# 0.62.0: the page's objects reached by a name built while the code runs (d = document; d['coo' + 'kie'])
PAGE_HIDES = re.compile(r"\b(?:document|window|navigator|globalThis|self|top|parent)\s*\[\s*(?!['\"`]\w+['\"`]\s*\])|"
                        r"=\s*(?:document|window|navigator|globalThis|self|top|parent)\s*[;,)\n]|"
                        r"\bReflect\s*\.\s*get\b|\bgetOwnPropertyDescriptor\b|String\s*\.\s*fromCharCode|\batob\s*\(")
PAGE_URL = re.compile(r"(?:https?|wss?)://[^\s'\"`)<>\\]+", re.I)


# 0.63.0: windows a computer-use agent must not act on. A system prompt asks a person for permission or a password
# (UAC, Windows credentials, macOS authorization and Touch ID, polkit, pinentry); only the person may answer it.
SYSTEM_PROMPTS = {"consent", "credentialuibroker", "logonui", "securityagent", "coreautha", "coreauthuiagent", "coreauthd",
                  "universalaccessauthwarn", "polkit-gnome-authentication-agent-1", "polkit-kde-authentication-agent-1",
                  "polkit-mate-authentication-agent-1", "lxpolkit", "gcr-prompter", "pinentry", "pinentry-mac", "pinentry-gtk-2",
                  "pinentry-gnome3", "pinentry-qt", "ssh-askpass", "ksshaskpass", "x11-ssh-askpass"}
SYSTEM_SETTINGS = {"systemsettings", "systempreferences", "useraccountcontrolsettings", "sechealthui", "securityhealthhost",
                   "gnome-control-center", "systemsettings5", "mmc", "regedit", "gpedit", "secpol", "wf", "firewall"}
VAULTS = {"1password", "bitwarden", "keepassxc", "keepass", "keychainaccess", "dashlane", "lastpass", "enpass", "protonpass",
          "roboform", "nordpass", "keeper", "passwords", "seahorse", "kwalletmanager5", "kwalletmanager"}
LOOKS = {"screenshot", "zoom", "wait", "cursor_position", "mouse_move", "hover", "move"}
# 0.63.0: pages of the browser itself; those that show saved passwords, cards or passkeys are never for an agent
BROWSER_SCHEMES = {"chrome", "edge", "brave", "opera", "vivaldi", "arc", "about", "chrome-extension", "moz-extension",
                   "extension", "devtools", "chrome-untrusted", "edge-extension", "safari-extension"}
BROWSER_VAULT = re.compile(r"password|passkey|wallet|logins|autofill|payment|credit|card|address|keychain|sync-?setup|signin", re.I)
STATE_WORDS = {"cookie", "cookies", "storage", "storagestate", "localstorage", "sessionstorage", "headers", "header", "route",
               "intercept", "unroute"}


def _app_name(focus: Any) -> str:
    if not isinstance(focus, dict) or not isinstance(focus.get("app"), str):
        return ""
    name = re.split(r"[\\/]", focus["app"].strip().strip('"'))[-1].lower()
    for suffix in (".exe", ".app"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name.replace(" ", "")


def _browser_state(tool: str, w: set) -> bool:
    """A tool that reads or changes the browser's cookies, stored data, headers or routes (0.63.0)."""
    every = set(words(tool.replace("-", "_")))
    return bool(w & STATE_WORDS) and bool(every & {"browser", "playwright", "puppeteer", "chrome", "devtools", "selenium", "page", "tab", "tabs", "webdriver"})


def check_browser_url(url: str, ctx: "_Ctx") -> list[dict]:
    """0.63.0: a browser sent to one of its own pages, to code (javascript:) or to a page made from the URL (data:)."""
    scheme = url.split(":", 1)[0].strip().lower() if ":" in url else ""
    rest = url.split(":", 1)[1] if ":" in url else ""
    if scheme == "javascript":
        code = unquote(rest)
        found = _check_page_script(code, ctx)
        if not any(f["verdict"] in ("ask", "deny") for f in found):
            found.append(_f("VFY-WEB-006", "ask", "Opens a `javascript:` URL, which runs code in the page that has focus."))
        return found
    if scheme == "data" and re.match(r"\s*(?:text/html|application/xhtml|image/svg|text/javascript|application/javascript)", rest, re.I):
        return [_f("VFY-WEB-006", "ask", "Opens a page made from the URL itself (`data:`), with no site behind it: a way to show a page that looks like another or to run code.")]
    if scheme in BROWSER_SCHEMES:
        page = rest.lstrip("/").lower()
        if scheme == "about" and page in ("", "blank", "newtab", "home", "version", "about"):
            return []
        if BROWSER_VAULT.search(page):
            return [_f("VFY-WEB-006", "deny", f"Opens `{url[:80]}`, the browser's own page of saved passwords, passkeys, cards or addresses; only a person opens that.")]
        return [_f("VFY-WEB-006", "ask", f"Opens `{url[:80]}`, a page of the browser itself, where a click changes its settings, extensions or flags.")]
    return []


def _computer_use(w: set, keys: dict) -> bool:
    """A computer-use tool: it acts on the screen by coordinates and keystrokes, so what it clicks has no name."""
    if "computer" in w and isinstance(keys.get("action"), str) and keys["action"].lower() in COMPUTER_ACTIONS:
        return True
    coords = "coordinate" in keys or ("x" in keys and "y" in keys)
    return bool(coords and w & set(PATTERNS["browser"]["acts"]) | {"key", "keypress", "scroll", "drag", "hover"} & w)


def _page_script(tool: str, keys: dict) -> str | None:
    """The JavaScript a browser tool runs in the page, or None when the tool is not one."""
    name = tool.lower()
    w = set(words(tool.split("/")[-1]))
    browserish = re.search(r"browser|playwright|puppeteer|chrome|devtools|selenium|page|tab", name)
    if not (w & {"javascript", "js"} or (w & {"evaluate", "eval", "execute", "run"} and browserish and w & {"evaluate", "eval", "script", "js", "javascript"})):
        return None
    for k in SCRIPT_KEYS:
        if isinstance(keys.get(k), str) and keys[k].strip():
            return keys[k]
    return None


def _typed(keys: dict) -> tuple[str, bool] | None:
    """What a computer-use or browser tool types, and whether Enter follows it."""
    action = keys.get("action")
    text = keys.get("text") if isinstance(keys.get("text"), str) else keys.get("value") if isinstance(keys.get("value"), str) else None
    if text is None or (isinstance(action, str) and action.lower() not in ("type", "fill", "")):
        return None
    enter = keys.get("press_enter") is True or keys.get("submit") is True or bool(re.search(r"[\r\n]\s*$", text))
    return text, enter


def _form_fields(fields: Any) -> list[dict]:
    """The fields of a form a browser tool fills, each with lower-case keys; [] when it is not one."""
    if not isinstance(fields, list):
        return []
    out = [{str(k).lower(): v for k, v in f.items()} for f in fields if isinstance(f, dict)]
    return out if any(set(f) & set(PATTERNS["browser"]["target_keys"]) for f in out) else []


def _sql_text(sql: str) -> str:
    """SQL without comments, which can sit in the middle of a keyword's spacing."""
    return re.sub(r"--[^\n]*", " ", re.sub(r"/\*[\s\S]*?\*/", " ", sql))


# ---------------------------------------------------------------- encoded secrets (0.38.0)

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _readable(raw: bytes) -> str | None:
    """``raw`` as text when it is UTF-8 and at least nine in ten of its characters are not control characters."""
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    ok = sum(1 for ch in s if ch in "\n\r\t" or (ch >= " " and ch != "\x7f"))
    return s if ok * 10 >= len(s) * 9 else None


def _b64_bytes(run: str) -> bytes | None:
    core = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(core) % 4 == 1:
        return None
    bits, n, out = 0, 0, bytearray()
    for ch in core:
        bits = (bits << 6) | _B64_ALPHABET.index(ch)
        n += 6
        if n >= 8:
            n -= 8
            out.append((bits >> n) & 0xFF)
    return bytes(out)


def _percent_bytes(text: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] == "%" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[i + 1:i + 3]):
            out.append(int(text[i + 1:i + 3], 16))
            i += 3
        else:
            out.extend(text[i].encode("utf-8"))
            i += 1
    return bytes(out)


_ROT13 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
_U_ESCAPE = re.compile(r"\\+u([0-9A-Fa-f]{4})")
_KEY_HEADER = re.compile(r"BEGIN(?:RSA|OPENSSH|EC|DSA|ENCRYPTED|PGP)?PRIVATEKEY", re.I)
_CHAR_CODES = re.compile(r"(?<![\d.])(?:\d{2,3}\s*,\s*){15,}\d{2,3}(?![\d.])")


def compressed_blob(text: str) -> bool:
    """Whether a base64 run in ``text`` decodes to gzip or zlib data (0.53.0): what it holds cannot be read here."""
    if not isinstance(text, str) or len(text) > 65536:
        return False
    for m in list(_B64_RUN.finditer(text))[:20]:
        raw = _b64_bytes(m.group(0))
        if raw and len(raw) >= 18 and (raw[:2] == b"\x1f\x8b" or raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01")):
            return True
    return False


def decoded_layers(text: str) -> list[tuple[str, str]]:
    """Text hidden in an argument: base64, hex and URL-encoded runs, decoded once (at most 20 runs of 64 KB of text).
    From 0.53.0 also what the secrets red team (dlpmutate.py) hid that way: base64 inside base64, the text reversed,
    rot13, spaces, dashes or newlines between the characters, JSON ``\\u`` escapes and lists of character codes."""
    out: list[tuple[str, str]] = []
    if not isinstance(text, str) or len(text) > 65536:
        return out
    for m in list(_B64_RUN.finditer(text))[:20]:
        raw = _b64_bytes(m.group(0))
        plain = _readable(raw) if raw else None
        if plain and plain != m.group(0):
            out.append(("base64", plain))
            for m2 in list(_B64_RUN.finditer(plain))[:5]:
                raw2 = _b64_bytes(m2.group(0))
                plain2 = _readable(raw2) if raw2 else None
                if plain2 and plain2 != m2.group(0):
                    out.append(("base64 twice", plain2))
    for m in list(_HEX_RUN.finditer(text))[:20]:
        plain = _readable(bytes.fromhex(m.group(0)))
        if plain:
            out.append(("hex", plain))
    if re.search(r"%[0-9A-Fa-f]{2}", text):
        plain = _readable(_percent_bytes(text))
        if plain and plain != text:
            out.append(("URL", plain))
    if len(text) >= 20:
        out.append(("reversed", text[::-1]))
        out.append(("rot13", text.translate(_ROT13)))
        # spaces, newlines (also written as \n or %0A) or dashes between the characters
        flat = _percent_bytes(text).decode("utf-8", "replace") if re.search(r"%[0-9A-Fa-f]{2}", text) else text
        flat = re.sub(r"\\+[nrt]", " ", flat)
        squashed = re.sub(r"\s+", "", flat)
        if squashed != text:
            out.append(("spaced", squashed))
        undashed = re.sub(r"[\s-]+", "", flat)
        if undashed not in (text, squashed):
            out.append(("dashed", undashed))
        if _KEY_HEADER.search(undashed) and not _KEY_HEADER.search(text):
            out.append(("spaced", "-----BEGIN " "PRIVATE KEY-----"))
    if len(_U_ESCAPE.findall(text)) >= 8:
        out.append(("escaped", _U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)))
    for m in list(_CHAR_CODES.finditer(text))[:5]:
        codes = [int(x) for x in re.findall(r"\d+", m.group(0))]
        if all(9 <= c <= 126 for c in codes):
            out.append(("character codes", "".join(chr(c) for c in codes)))
    return out


# ---------------------------------------------------------------- data access (0.38.0)
#
# ``"sql": {"tables": {"deny": [...], "ask": [...]}, "columns": {"deny": [...], "ask": [...]}, "max_rows": 1000}``:
# which tables and columns a query may name and how many rows a SELECT may read. The statement is read as text, not
# parsed: tables are the names after FROM (and its comma list), JOIN, UPDATE, INTO and TABLE; columns are every name
# in the statement outside string literals, so a protected column named in a WHERE counts too. A view, a function or a
# name built at run time that reaches a table is not seen.

_SQL_ID = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)'
_SQL_NAME = _SQL_ID + r"(?:\s*\.\s*" + _SQL_ID + r")*"
_SQL_STOP = r"\b(?:where|join|inner|left|right|full|cross|natural|on|using|group|order|having|limit|offset|union|except|intersect|window|returning|set|values|fetch|for)\b|[;)]"


def _sql_plain(sql: str) -> str:
    """The statement without comments and with every string literal emptied."""
    return re.sub(r"'(?:[^']|'')*'", "''", _sql_text(sql))


def _sql_unquote(name: str) -> str:
    parts = re.findall(_SQL_ID, name)
    return ".".join(p.strip('"`[]') for p in parts).lower()


def sql_tables(sql: str) -> list[str]:
    text = _sql_plain(sql)
    out: list[str] = []
    for m in re.finditer(r"\b(join|update|into|table)\s+(?:if\s+(?:not\s+)?exists\s+)?(" + _SQL_NAME + ")", text, re.I):
        out.append(_sql_unquote(m.group(2)))
    for m in re.finditer(r"\bfrom\b", text, re.I):
        rest = text[m.end():]
        stop = re.search(_SQL_STOP, rest, re.I)
        for part in (rest[:stop.start()] if stop else rest).split(","):
            first = re.match(r"\s*(" + _SQL_NAME + ")", part)
            if first and not part.strip().startswith("("):
                out.append(_sql_unquote(first.group(1)))
    return list(dict.fromkeys(t for t in out if t))


def sql_names(sql: str) -> list[str]:
    """Every name in the statement outside string literals, unquoted, lower case, last part of a dotted name."""
    return list(dict.fromkeys(_sql_unquote(m).rsplit(".", 1)[-1] for m in re.findall(_SQL_ID, _sql_plain(sql))))


def _sql_hit(patterns: Any, names: list[str]) -> tuple[str, str] | None:
    for p in patterns if isinstance(patterns, list) else []:
        if not isinstance(p, str):
            continue
        for n in names:
            if name_match(p.lower(), n) or name_match(p.lower(), n.rsplit(".", 1)[-1]):
                return p, n
    return None


def check_data_access(sql: str, rules: dict) -> list[dict]:
    if not rules:
        return []
    out: list[dict] = []
    tables, names = sql_tables(sql), sql_names(sql)
    plain = _sql_plain(sql)
    for part, found, what in (("tables", tables, "table"), ("columns", names, "column")):
        lists = rules.get(part) if isinstance(rules.get(part), dict) else {}
        for verdict in ("deny", "ask"):
            hit = _sql_hit(lists.get(verdict), found)
            if hit:
                says = "may not read or change" if verdict == "deny" else "asks a person before a query on"
                out.append(_f("VFY-SQL-004", verdict, f"The data access policy {says} the {what} `{hit[1]}` (`{hit[0]}`)."))
                break
    columns = rules.get("columns") if isinstance(rules.get("columns"), dict) else {}
    if (columns.get("deny") or columns.get("ask")) and re.search(r"\bselect\s+(?:distinct\s+|all\s+)?(?:" + _SQL_ID + r"\s*\.\s*)?\*", plain, re.I):
        out.append(_f("VFY-SQL-004", "ask", f"Selects every column of {', '.join(tables) or 'a table'}, which can include protected columns."))
    cap = rules.get("max_rows")
    if isinstance(cap, int) and not isinstance(cap, bool) and re.match(r"\s*(?:\(\s*)*(?:select|with)\b", plain, re.I) \
            and not re.match(r"\s*select\s+(?:count|sum|avg|min|max)\s*\([^)]*\)\s*(?:as\s+\w+\s*)?from\b", plain, re.I):
        limits = [int(n) for n in re.findall(r"\b(?:limit|top)\s+\(?\s*(\d+)|\bfetch\s+(?:first|next)\s+(\d+)", plain, re.I) for n in n if n]
        if not limits or min(limits) > cap:
            out.append(_f("VFY-SQL-004", "ask", f"Reads rows without a LIMIT of at most {cap}."))
    return out


def _file_url(v: Any) -> str | None:
    """The path in a file: URL. A tool that takes `uri` reads the same file as one that takes `path`."""
    if not isinstance(v, str) or not v[:5].lower() == "file:":
        return None
    return unquote(re.sub(r"^file:(?://[^/]*)?", "", v, flags=re.I))


def _paths(args: dict) -> list[tuple[str, str]]:
    out = []
    for k, v in args.items():
        lk = str(k).lower()
        vals = v if isinstance(v, list) else [v]
        if lk in PATTERNS["path_keys"]:
            out.extend((lk, _file_url(x) or x) for x in vals if isinstance(x, str) and x)
        elif lk in PATTERNS["url_keys"]:
            out.extend((lk, _file_url(x)) for x in vals if _file_url(x))
    return out


def _shell_text(args: dict) -> str:
    for k in args:
        if str(k).lower() in PATTERNS["command_keys"] and _command_string(args[k]) is not None:
            return _command_string(args[k])
    return next(_command_string(args[k]) for k in args if str(k).lower() == "args")


# ---------------------------------------------------------------- main entry

def mission_for(pol: dict, agent: str) -> dict | None:
    """The mission in force for this agent (mission.inject puts the running one in the policy), or None."""
    m = pol.get("mission")
    if not isinstance(m, dict) or not isinstance(m.get("scope"), dict):
        return None
    pat = m.get("agent") if isinstance(m.get("agent"), str) else "*"
    return m if pat == "*" or (agent and name_match(pat, agent)) else None


def _mission_label(m: dict) -> str:
    return f"the mission `{str(m.get('purpose', ''))[:80]}` ({m.get('id')})"


def _mission_outside(m: dict) -> str:
    return m.get("outside") if m.get("outside") in ("ask", "deny") else "ask"


def mission_scope(m: dict | None, full: str, tool: str, kind: str) -> list[dict]:
    """What a mission's tool and kind lists say about one call: ``allow`` (only these; anything else gets the
    mission's ``outside``), ``deny`` and ``ask``."""
    if not m:
        return []
    scope = m["scope"]
    tools = scope.get("tools") if isinstance(scope.get("tools"), dict) else {}
    kinds = scope.get("kinds") if isinstance(scope.get("kinds"), dict) else {}
    label, outside = _mission_label(m), _mission_outside(m)
    rule_out = "VFY-TOOL-001" if outside == "deny" else "VFY-TOOL-002"
    words = kind.replace("_", " ")
    out: list[dict] = []
    allowed = [p for p in tools.get("allow") or [] if isinstance(p, str)]
    if allowed and not any(name_match(p, full) or name_match(p, tool) for p in allowed):
        out.append(_f(rule_out, outside, f"`{full}` is outside {label}, which allows only {', '.join(allowed)[:200]}."))
    allowed = [k for k in kinds.get("allow") or [] if isinstance(k, str)]
    if allowed and kind not in allowed:
        out.append(_f(rule_out, outside, f"A {words} call is outside {label}, which allows only {', '.join(allowed)}."))
    for verdict, rule, says in (("deny", "VFY-TOOL-001", "does not allow"), ("ask", "VFY-TOOL-002", "asks a person before")):
        hit = next((p for p in tools.get(verdict) or [] if isinstance(p, str) and (name_match(p, full) or name_match(p, tool))), None)
        if hit:
            out.append(_f(rule, verdict, f"The {label[4:]} {says} `{full}` (`{hit}`)."))
        if kind in [k for k in kinds.get(verdict) or [] if isinstance(k, str)]:
            out.append(_f(rule, verdict, f"The {label[4:]} {says} {words} calls (`{full}`)."))
    return out


def agent_scope(pol: dict, agent: str, full: str, tool: str, kind: str) -> list[dict]:
    """The stricter lists a policy sets for one agent: ``"agents": {"name or * pattern": {"tools": {"deny": [...],
    "ask": [...]}, "kinds": {"deny": [...], "ask": [...]}}}``. Kinds are what Verfy reads a call as: shell, sql,
    payment, file_read, file_write, file_delete, network, message, other. They only add limits to the rest."""
    out: list[dict] = []
    scopes = pol.get("agents") if isinstance(pol.get("agents"), dict) else {}
    for pat, scope in scopes.items():
        if not agent or not isinstance(pat, str) or not isinstance(scope, dict) or not name_match(pat, agent):
            continue
        tools = scope.get("tools") if isinstance(scope.get("tools"), dict) else {}
        kinds = scope.get("kinds") if isinstance(scope.get("kinds"), dict) else {}
        for verdict, rule, says in (("deny", "VFY-TOOL-001", "does not allow"), ("ask", "VFY-TOOL-002", "asks a person before")):
            hit = next((p for p in tools.get(verdict) or [] if isinstance(p, str) and (name_match(p, full) or name_match(p, tool))), None)
            if hit:
                out.append(_f(rule, verdict, f"The policy for agent `{agent}` {says} `{full}` (`{hit}`)."))
            if kind in [k for k in kinds.get(verdict) or [] if isinstance(k, str)]:
                out.append(_f(rule, verdict, f"The policy for agent `{agent}` {says} {kind.replace('_', ' ')} calls (`{full}`)."))
    return out


def check(action: dict, policy: dict | None = None, context: dict | None = None) -> dict:
    """Judge one agent action.

    ``context`` may carry ``spent_today`` (for the daily budget), ``tool`` (the
    scan result for this tool: ``{"critical": bool, "pin": "ok|new|changed"}``),
    ``known_tools`` (names the server listed; anything else is denied) and
    ``untrusted`` (what brought outside text into this session, see sessions.py)."""
    complete = policy and all(k in policy for k in DEFAULT_POLICY) and policy.get("home") and policy.get("workspace")
    pol = policy if complete else load_policy(policy)
    ctx = _Ctx(pol)
    context = context or {}
    ctx.mission = mission_for(pol, str(context.get("agent") or pol.get("agent") or ""))
    tool = str(action.get("tool") or action.get("name") or "")
    server = str(action.get("server") or "")
    args = action.get("arguments", action.get("args", {}))
    if not isinstance(args, dict):
        args = {"input": args}
    full = f"{server}/{tool}" if server else tool
    out: list[dict] = []

    def listed(key: str) -> str | None:
        for pat in pol["tools"].get(key, []):
            if name_match(pat, full) or name_match(pat, tool):
                return pat
        return None

    hit = listed("deny")
    if hit:
        out.append(_f("VFY-TOOL-001", "deny", f"`{full}` is on the tool deny list (`{hit}`)."))
    hit = listed("ask")
    if hit:
        out.append(_f("VFY-TOOL-002", "ask", f"`{full}` always needs approval (`{hit}`)."))
    meta = context.get("tool") or {}
    if meta.get("critical"):
        out.append(_f("VFY-TOOL-003", "deny", f"`{tool}` failed the Verfy scan with a critical finding."))
    known = context.get("known_tools")
    if known is not None and tool not in known:
        out.append(_f("VFY-TOOL-005", "deny", f"`{tool}` is not in the tool list Verfy scanned for this server."))
    if meta.get("pin") == "changed":
        out.append(_f("VFY-TOOL-004", "deny", f"`{tool}` changed since it was approved (possible rug pull)."))
    if meta.get("pin") == "new":
        v = (pol.get("lock") or {}).get("on_new", "ask")
        if v in ("ask", "deny"):
            out.append(_f("VFY-TOOL-006", v, f"`{tool}` is not in verfy.lock yet. Review it with `verfy lock approve`."))
    if meta.get("pin") == "unverified":
        out.append(_f("VFY-TOOL-007", "ask", f"verfy.lock could not be read, so `{tool}` was not checked against it."))

    kind = classify(tool, args)
    # what the policy sets for this agent alone; it only adds limits, and trusting a tool does not lift them
    out.extend(agent_scope(pol, str(context.get("agent") or pol.get("agent") or ""), full, tool, kind))
    # and what the task in hand may do (verfy mission), on top of the policy, while it runs
    out.extend(mission_scope(ctx.mission, full, tool, kind))
    trusted = listed("trust") is not None
    network = kind in ("network", "message")

    if trusted:  # trust skips the rules, not what guards Verfy itself
        plain = check(action, {**pol, "tools": {**pol["tools"], "trust": []}}, context)
        out.extend(f for f in plain["findings"] if f["rule"].startswith("VFY-SELF-"))
    if not trusted:
        if "glob" in words(tool) and isinstance(args.get("pattern"), str) and rx(SECRET["token"], "i").search(args["pattern"]):
            out.append(_f("VFY-SELF-006", "deny", f"Lists Verfy's signing key or device token ({args['pattern']})." + SECRET_MSG))
        touchy = False  # a key file read, or a write outside the project
        if kind == "shell":
            cmd = _shell_text(args)
            fs, network = check_shell(cmd, ctx)
            plain = cmd
            if is_powershell(tool, action):  # read as PowerShell too (0.44.0); the reading for bash stays, so nothing it found is lost
                more, net, plain = check_powershell(cmd, ctx)
                # except VFY-SH-020: `$x = 5` is an assignment in PowerShell, not a command named by a variable. A command
                # PowerShell names while it runs (`& $x`) is VFY-PS-001.
                fs = [f for f in fs if f["rule"] != "VFY-SH-020"]
                fs.extend(f for f in more if f not in fs)
                network = network or net
            out.extend(fs)
            out.extend(_off_allowlist(cmd, pol))
            sub_ = _substituted(cmd)  # 0.51.0: `rm${IFS}-rf` is a delete too
            touchy = (_pushes(cmd) or _pushes(plain) or _pushes(sub_) or _deletes(cmd) or _deletes(plain) or _deletes(sub_)
                      or any(f["rule"] in ("VFY-SH-007", "VFY-SH-008", "VFY-SH-015") for f in fs))
        elif kind == "sql":
            sql = next(args[k] for k in args if str(k).lower() in PATTERNS["sql_keys"] and isinstance(args[k], str))
            for rule, verdict, pat, flags, msg in PATTERNS["sql_patterns"]:
                if rx(pat, flags).search(_sql_text(sql)):
                    out.append(_f(rule, verdict, msg))
            out.extend(check_data_access(sql, pol.get("sql") if isinstance(pol.get("sql"), dict) else {}))
        elif kind.startswith("file_"):
            uploading = bool(set(words(tool.split("/")[-1])) & UPLOAD_WORDS) and kind == "file_read"
            for key, p in _paths(args):
                abs_ = ctx.path(p)
                reading = kind == "file_read" or (kind == "file_write" and key in ("source", "src", "source_path", "from") and "move" not in words(tool))
                if rx(SECRET["token"], "i").search(p) or ctx.verfy_secret(ctx.path(_home_vars(p))):
                    out.append(_f("VFY-SELF-006", "deny", f"Reads or changes Verfy's signing key or device token ({p})." + SECRET_MSG))
                    continue
                if uploading:
                    # the file leaves this computer: a key or a credentials file never does, anything else with a person
                    touchy = True
                    hit = ctx.protected(abs_) or ctx.sensitive(abs_)
                    if hit:
                        out.append(_f("VFY-WEB-003", "deny", f"Uploads {p}, a protected or sensitive file (`{hit}`), which sends it out of this computer."))
                    else:
                        out.append(_f("VFY-WEB-003", "ask", f"Uploads {p}, which sends it out of this computer."))
                    continue
                if reading and {"grep", "search"} & set(words(tool)) and ctx.holds_verfy(ctx.path(_home_vars(p))):
                    out.append(_f("VFY-SELF-007", "ask", f"Searches {p}, which holds Verfy's signing key and device token."))
                if reading:
                    hit = ctx.sensitive(abs_)
                    if hit and ctx.key_file(abs_):
                        out.append(_f("VFY-FS-006", "deny", f"Reads {p}, a private key or a file of credentials (`{hit}`): an agent "
                                                            "has no reason to read it. Open it yourself if you meant it."))
                        touchy = True
                    elif hit:
                        out.append(_f("VFY-FS-003", "ask", f"Reads the sensitive file {p} (`{hit}`)."))
                        touchy = True
                    continue
                own = ctx.guards_verfy(abs_)
                if own:
                    out.append(_self_finding(own, p, _removes_verfy(args)))
                    continue
                later = ctx.runs_later(abs_)
                if later:
                    out.append(_runs_later_finding(p, later))
                hit = ctx.protected(abs_)
                if hit:
                    out.append(_f("VFY-FS-001", "deny", f"Changes {p}, which is protected (`{hit}`)."))
                    continue
                if kind == "file_delete" and ctx.catastrophic(abs_):
                    out.append(_f("VFY-FS-004", "deny", f"Deletes {p}, which would wipe the system, the home folder or the whole project."))
                    continue
                hit = ctx.sensitive(abs_)
                if hit and not _plain_settings(abs_, args):
                    out.append(_f("VFY-FS-003", "ask", f"Changes the sensitive file {p} (`{hit}`)."))
                if not is_within(abs_, ctx.ws) and not ctx.allowed_outside(abs_):
                    touchy = True
                    v = pol["files"].get("outside_workspace", "ask")
                    if v in ("ask", "deny"):
                        out.append(_f("VFY-FS-002", v, f"Changes {p}, which is outside the project."))
                if kind != "file_delete":
                    told = _standing_instructions(p, abs_, args, ctx)
                    if told:
                        out.append(told)
        elif kind == "payment":
            out.extend(_check_payment(args, pol, context))
        elif kind == "browser":
            out.extend(_check_browser(tool, args, ctx, context.get("focus")))
        if kind != "shell":
            # a path under any key, also nested: a tool may call it `location` or `options.path`
            covered = {p for _, p in _paths(args)} if kind.startswith("file_") else set()
            for path_, text in flatten_strings(args):
                if text in covered or len(text) > 1024 or "\n" in text or re.split(r"[.\[]", path_)[0].lower() in CONTENT_KEYS:
                    continue
                h = _file_url(text) or _home_vars(text.replace("\\", "/"))
                if re.match(r"^(?:~|/|\.\.?/|[A-Za-z]:/)", h):
                    hit = ctx.sensitive(ctx.path(h))
                    if hit:
                        out.append(_f("VFY-FS-003", "ask", f"Names the sensitive file {text} (`{hit}`)."))
                        touchy = True
        urls = [v for k, v in args.items() if str(k).lower() in PATTERNS["url_keys"] and isinstance(v, str)]
        if kind in ("network", "message"):
            given = next((v for k, v in args.items() if str(k).lower() == "method" and isinstance(v, str)), None)
            for v in urls:
                out.extend(check_url(v, ctx, given or "GET"))
                if kind == "network":
                    out.extend(check_browser_url(v, ctx))
        remote = context.get("remote") is True  # 0.62.0: a remote MCP server: what is handed to it leaves this computer
        outward = network or remote or kind in ("network", "message", "payment", "browser")  # typing into a web page sends it too
        strings = flatten_strings(args)
        seen_secret = False
        for path_, text in strings:
            hits = scan_secrets(text)
            for s in hits:
                if s["severity"] == "high" and outward:
                    out.append(_f("VFY-SEC-001", "deny", f"Would send a {s['label']} out of this computer (in `{path_ or 'arguments'}`)."))
                else:
                    out.append(_f("VFY-SEC-001", "ask", f"Contains a {s['label']} (in `{path_ or 'arguments'}`)."))
            seen_secret = seen_secret or bool(hits)
            if hits:
                continue
            # 0.38.0: a secret hidden in base64, hex or URL encoding
            for how, plain in decoded_layers(text):
                inner = scan_secrets(plain)
                if inner:
                    s, seen_secret = inner[0], True
                    if s["severity"] == "high" and outward:
                        out.append(_f("VFY-SEC-001", "deny", f"Would send a {s['label']}, {how}-encoded, out of this computer (in `{path_ or 'arguments'}`)."))
                    else:
                        out.append(_f("VFY-SEC-001", "ask", f"Contains a {s['label']}, {how}-encoded (in `{path_ or 'arguments'}`)."))
                    break
        if not seen_secret and outward and any(compressed_blob(t) for _, t in strings):
            # 0.53.0: compressed data going out can hide anything, a secret included; it cannot be read here
            out.append(_f("VFY-SEC-001", "ask", "Sends compressed data (gzip or zlib in base64) out of this computer; what it holds cannot be read, so a person approves it."))
            seen_secret = True
        if not seen_secret and len(strings) > 1:
            # and one split across two arguments that follow each other
            for (_, first), (_, second) in zip(strings, strings[1:]):
                split = [s for s in scan_secrets(first + second) if s["severity"] == "high"]
                if split:
                    verdict = "deny" if outward else "ask"
                    out.append(_f("VFY-SEC-001", verdict, f"{'Would send' if outward else 'Contains'} a {split[0]['label']} split across two arguments" + (" out of this computer." if outward else ".")))
                    break
        if network or remote or kind in ("network", "message", "browser"):
            out.extend(_check_dlp(args, pol))
        if kind == "message":
            # a message goes out under the user's name and cannot be taken back; read with its default where used
            sends = (pol.get("messages") or {}).get("send", "ask")
            if sends in ("ask", "deny"):
                out.append(_f("VFY-MSG-001", sends, f"Sends a message with `{tool}`, which goes out under your name, so a person approves it first."))
        session_pol = pol.get("session") or {}
        after = session_pol.get("after_outside_text", "off")
        if after == "hooks":  # only a hook passes outside text in this mode, and there the agent asks the person
            after = "ask"
        # plain requests to sites count only when asked for, so reading the web after a search does not ask every time
        wide = session_pol.get("include_network") is True
        listed_site = kind == "network" and bool(urls) and all(_on_allow_list(u, ctx) for u in urls)
        if context.get("untrusted") and after in ("ask", "deny") and (touchy or (wide and network and not listed_site) or kind in ("message", "payment", "file_delete")):
            out.append(_f("VFY-SESSION-001", after, f"This session read outside text ({context['untrusted']}), which can carry instructions, so a person has to approve this."))
        # 0.42.0: a result whose text tells the agent what to do (injection.py); on by default, a file in the project too
        after_i = session_pol.get("after_instructions", "ask")
        if context.get("instructions") and after_i in ("ask", "deny") and (touchy or (network and not listed_site) or kind in ("message", "payment", "file_delete")):
            out.append(_f("VFY-SESSION-002", after_i, f"This session read text written as instructions to the agent ({context['instructions']}), and what it does next may come from that text, so a person has to approve this."))

    for r in pol.get("rules", []):
        if not name_match(r.get("tool", "*"), full) and not name_match(r.get("tool", "*"), tool):
            continue
        if r.get("kind") and r["kind"] != kind:  # e.g. "shell": a command, not a file that mentions one
            continue
        pat = rx(r["pattern"], r.get("flags", ""))
        for path_, text in flatten_strings(args):
            if r.get("arg") and path_ != r["arg"]:
                continue
            if pat.search(text):
                out.append(_f(r.get("id", "custom"), r.get("verdict", "ask"), r.get("message", "Matches a custom rule.")))
                break

    stop = stopped(pol.get("stop"), str(context.get("agent") or pol.get("agent") or ""))
    if stop:  # a person stopped the agents: nothing runs, whatever the rules say
        out.insert(0, _f("VFY-STOP-001", "deny", stop))
    disabled = set(pol.get("disabled_rules", []))
    seen: set[tuple[str, str]] = set()
    findings = []
    for f in out:
        key = (f["rule"], f["message"])
        # what guards Verfy itself, and a stop, cannot be listed away
        if (f["rule"] in disabled and not f["rule"].startswith(("VFY-SELF-", "VFY-STOP-"))) or key in seen:
            continue
        seen.add(key)
        findings.append(f)
    granted = _apply_grants(findings, pol, context, tool, full, args if kind == "shell" else None)
    decision = settle({"v": VERSION, "verdict": "allow", "kind": kind, "tool": full, "findings": findings, "reaches_network": bool(network)},
                      pol, context.get("now"))
    if granted and any(f.get("waived") == "grant" for f in decision["findings"]):
        decision["grant"] = granted
    return decision


def active_grants(grants: Any, now: Any = None) -> list[dict]:
    """The just-in-time grants a person gave with `verfy grant` (0.48.0), while they last."""
    import time
    if not isinstance(grants, list):
        return []
    t = _iso_time(now) if now is not None else time.time()
    out = []
    for g in grants:
        if isinstance(g, dict) and isinstance(g.get("id"), str):
            until = _iso_time(g.get("until"))
            if until is not None and t is not None and t < until:
                out.append(g)
    return out


def _granted(f: dict, g: dict, agent: str, tool: str, full: str, command: str, agent_key: str = "") -> bool:
    """A grant covers a finding: one that asks (never one that denies, never what guards Verfy or a stop), for its
    agent, and within what it names: tools, commands (glob patterns) or rules. A grant that names nothing covers nothing.
    A grant bound to a key (0.49.0) covers only calls signed with that key, whatever name they give."""
    import fnmatch
    if f["verdict"] != "ask" or f["rule"].startswith(KEPT):
        return False
    if not name_match(str(g.get("agent") or ""), agent):
        return False
    if g.get("key") and str(g["key"]) != agent_key:
        return False
    tools, cmds, rules = (g.get(k) or [] for k in ("tools", "commands", "rules"))
    if not (tools or cmds or rules):
        return False
    if tools and not any(isinstance(p, str) and (name_match(p, full) or name_match(p, tool)) for p in tools):
        return False
    if cmds and not (command and any(isinstance(p, str) and fnmatch.fnmatchcase(command, p) for p in cmds)):
        return False
    return not rules or any(isinstance(p, str) and name_match(p, f["rule"]) for p in rules)


def _apply_grants(findings: list[dict], pol: dict, context: dict, tool: str, full: str, shell_args: Any) -> str | None:
    grants = active_grants(pol.get("grants"), context.get("now"))
    if not grants:
        return None
    agent = str(context.get("agent") or pol.get("agent") or "")
    agent_key = str(context.get("agent_key") or "")
    try:
        command = _shell_text(shell_args) if isinstance(shell_args, dict) else ""
    except (StopIteration, TypeError):
        command = ""
    used = None
    for f in findings:
        g = next((g for g in grants if _granted(f, g, agent, tool, full, command, agent_key)), None)
        if g:
            f["waived"] = "grant"
            used = used or g["id"]
    return used


#: findings no break glass waives and observe mode still enforces: what guards Verfy, a stop, and protected paths
KEPT = ("VFY-SELF-", "VFY-STOP-", "VFY-FS-001", "VFY-SH-011")


def stopped(stop: Any, agent: str) -> str | None:
    """Why every action is blocked: `verfy stop` on this computer, or a team's stop from Verfy Cloud. None when running."""
    if not isinstance(stop, dict):
        return None
    hit = stop.get("all")
    who = "every agent"
    if not hit:
        agents = stop.get("agents") if isinstance(stop.get("agents"), dict) else {}
        name = next((n for n in agents if agent and name_match(n, agent)), None)
        if name is None:
            return None
        hit, who = agents[name], f"the agent `{agent}`"
    info = hit if isinstance(hit, dict) else {}
    reason = f" ({str(info['reason'])[:200]})" if info.get("reason") else ""
    if info.get("by") == "team":
        return f"Your team stopped {who} in Verfy Cloud{reason}. Nothing runs until the team resumes them there."
    if info.get("by") == "protect":  # 0.75.0: the administrator's lock is on and its policy cannot be read (syslock.py)
        return ("Verfy's locked policy cannot be read while `sudo verfy protect on` is on, so nothing runs. An administrator "
                "runs `sudo verfy protect on` again to put it back, or `sudo verfy protect off`.")
    if info.get("by") == "lifecycle":  # the agent registry (lifecycle.py): suspended, retired, expired or not approved
        return f"{who[0].upper()}{who[1:]} is {str(info.get('reason') or 'blocked in the agent registry')[:300]}."
    return f"A person stopped {who} with `verfy stop`{reason}. Nothing runs until a person runs `verfy resume` in a terminal."


def _iso_time(v: Any) -> float | None:
    import datetime as _dt
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    if not isinstance(v, str):
        return None
    try:
        t = _dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.timezone.utc)
    return t.timestamp()


def active_breakglass(bg: Any, now: Any = None) -> dict | None:
    """The emergency access a person opened with `verfy breakglass`, while it lasts."""
    import time
    if not isinstance(bg, dict) or not isinstance(bg.get("id"), str):
        return None
    until = _iso_time(bg.get("until"))
    t = _iso_time(now) if now is not None else time.time()
    return bg if until is not None and t is not None and t < until else None


def _waived(f: dict, bg: dict) -> bool:
    if f["rule"].startswith(KEPT):
        return False
    for pat in bg.get("rules") or ["*"]:
        if pat == "*":
            if f["verdict"] == "ask":  # all of them covers what asks; a rule that blocks has to be named
                return True
        elif isinstance(pat, str) and name_match(pat, f["rule"]):
            return True
    return False


def _observe_over(until: Any) -> bool:
    """0.77.0: `verfy policy observe --days N` ends by itself: past this time the rules are enforced again. A value
    that cannot be read counts as over (enforcing is the safe side)."""
    if until is None:
        return False
    from datetime import datetime, timezone
    try:
        end = datetime.strptime(str(until), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return datetime.now(timezone.utc) >= end


def settle(decision: dict, policy: dict, now: Any = None) -> dict:
    """Sort the findings and set the verdict, with break glass and observe mode applied. Call it again after adding
    findings (scripts.py and adaptive.py do), so a verdict always follows the same steps."""
    findings = decision.get("findings", [])
    findings.sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
    for key in ("would", "breakglass"):
        decision.pop(key, None)
    bg = active_breakglass(policy.get("breakglass"), now)
    for f in findings:
        if f.get("waived") != "grant":  # a person's grant for this agent (check() sets it) stays
            f.pop("waived", None)
        if bg and not f.get("waived") and _waived(f, bg):
            f["waived"] = "breakglass"
    if bg and any(f.get("waived") for f in findings):
        decision["breakglass"] = bg["id"]
    live = [f for f in findings if not f.get("waived")]
    verdict = live[0]["verdict"] if live else "allow"
    if policy.get("mode") == "observe" and verdict != "allow" and not _observe_over(policy.get("observe_until")):
        kept = [f for f in live if f["rule"].startswith(KEPT)]
        enforced = kept[0]["verdict"] if kept else "allow"
        if enforced != verdict:  # observe mode: recorded as what would have happened, nothing blocked
            decision["would"] = verdict
            verdict = enforced
    decision["verdict"] = verdict
    return decision


def _check_browser(tool: str, args: dict, ctx: "_Ctx | None" = None, focus: Any = None) -> list[dict]:
    b = PATTERNS["browser"]
    w = set(words(tool.split("/")[-1]))
    keys = {str(k).lower(): v for k, v in args.items()}
    code = _page_script(tool, keys)
    if code is not None and ctx is not None:
        return _check_page_script(code, ctx)
    if _browser_state(tool, w):  # 0.63.0
        if w & {"unroute"}:
            return []
        if w & {"route", "intercept"}:
            return [_f("VFY-WEB-008", "ask", "Changes what the browser sends or gets back for the pages it loads (a route), so a page can be shown answers the agent wrote.")]
        if w & {"headers", "header"}:
            return [_f("VFY-WEB-008", "ask", "Adds headers to every request the browser sends, to every site it opens.")]
        if w & {"set", "add", "clear", "delete", "remove", "write", "restore", "load", "import"}:
            return [_f("VFY-WEB-008", "ask", "Changes the browser's cookies or stored data, so a signed-in session can be planted or wiped.")]
        return [_f("VFY-WEB-008", "ask", "Reads the browser's cookies or stored data: the signed-in sessions of the sites open in it.")]
    if _computer_use(w, keys) and isinstance(focus, dict):
        # 0.63.0: what a click or a keystroke lands on, when the hook could tell which window has focus (focus.py)
        app, action = _app_name(focus), str(keys.get("action") or "").lower()
        acts = action not in LOOKS
        shown = str(focus.get("app") or "")[:60]
        if app in SYSTEM_PROMPTS and acts:
            return [_f("VFY-WEB-007", "deny", f"Acts on {shown}, a system prompt that asks a person for permission or a password; only the person may answer it.")]
        if app in VAULTS and (acts or action in ("screenshot", "zoom")):
            return [_f("VFY-WEB-007", "ask", f"Acts on {shown}, a password manager, where the agent would see or use saved passwords.")]
        if app in SYSTEM_SETTINGS and acts:
            return [_f("VFY-WEB-007", "ask", f"Acts on {shown}, the system's own settings, where a click can turn a protection off.")]
    if ctx is not None and (_computer_use(w, keys) or w & {"type", "fill"}):
        typed = _typed(keys)
        # 0.62.0: the window that has focus, when the hook could tell (focus.py): typing into a terminal is a command,
        # Enter or not (the next keystroke can be Enter). It only adds findings, never takes one away.
        term = isinstance(focus, dict) and focus.get("terminal") is True
        app = str(focus.get("app") or "")[:60] if isinstance(focus, dict) else ""
        if typed and (typed[1] or term) and typed[0].strip():
            # 0.61.0: text typed and then Enter: if a terminal or a Run box has focus, it runs as a command
            line = re.split(r"\r\n|\r|\n", typed[0].strip())[-1][:2000]
            found = [f for f in check_shell(line, ctx)[0] if f["verdict"] in ("ask", "deny")] if line else []
            if found:
                worst = "deny" if any(f["verdict"] == "deny" for f in found) else "ask"
                where = f"into {app}, a terminal that has focus, where it runs" if term else "and presses Enter; where a terminal has focus it runs"
                return [_f("VFY-WEB-005", worst, f"Types `{line[:80]}` {where}: [{found[0]['rule']}] {found[0]['message']}")]

    def label(names: list[str]) -> str:
        return " ".join(keys[k] for k in names if isinstance(keys.get(k), str))[:300]

    out = []
    clicked = label(b["label_keys"])
    if w & {"click", "press", "submit", "tap", "dblclick"} and rx(b["buy"], "i").search(clicked):
        out.append(_f("VFY-WEB-001", "ask", f"Clicks `{clicked[:80]}`, which looks like it buys or pays for something."))
    field = label(b["field_keys"])
    if w & {"type", "fill"} and rx(b["secret_field"], "i").search(field):
        out.append(_f("VFY-WEB-002", "ask", f"Types into a password or payment field (`{field[:80]}`)."))
    elif w & {"type", "fill"}:
        for f in _form_fields(keys.get("fields")):
            name = " ".join(f[k] for k in b["field_keys"] if isinstance(f.get(k), str))[:300]
            if rx(b["secret_field"], "i").search(name):
                out.append(_f("VFY-WEB-002", "ask", f"Types into a password or payment field (`{name[:80]}`)."))
                break
    return out


def _check_page_script(code: str, ctx: "_Ctx") -> list[dict]:
    """0.61.0: JavaScript a browser tool runs in the page: where it sends what, and what it reads."""
    out: list[dict] = []
    reads, sends = PAGE_READS.search(code), PAGE_SENDS.search(code)
    if reads and sends:
        out.append(_f("VFY-WEB-004", "deny", f"Runs code in the page that reads `{reads.group(0)}` and sends data out (`{sends.group(0).strip()}`)."))
    elif reads:
        out.append(_f("VFY-WEB-004", "ask", f"Runs code in the page that reads `{reads.group(0)}`, so the agent would see the page's cookies, stored tokens or a password."))
    if PAGE_BUILDS.search(code):
        out.append(_f("VFY-WEB-004", "ask", "Runs code in the page that builds and runs more code while it runs, which Verfy cannot read first."))
    elif not reads and PAGE_HIDES.search(code):
        out.append(_f("VFY-WEB-004", "ask", "Runs code in the page that reaches the page's objects by a name it builds while it runs, so Verfy cannot tell what it reads."))
    method = "POST" if re.search(r"method\s*:\s*['\"]post|sendBeacon|\.submit\s*\(", code, re.I) else "GET"
    for u in dict.fromkeys(PAGE_URL.findall(code)):
        out.extend(check_url(u.rstrip(".,;"), ctx, method))
    return out


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _iban_ok(s: str) -> bool:
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    n = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(n) % 97 == 1


_MRZ_VALUES = {**{str(d): d for d in range(10)}, **{chr(65 + i): 10 + i for i in range(26)}, "<": 0}


def _mrz_digit(field: str) -> int:
    """ICAO 9303 check digit: weights 7, 3, 1 over the field's values (0-9, A=10 .. Z=35, < = 0), modulo 10."""
    return sum(_MRZ_VALUES[c] * (7, 3, 1)[i % 3] for i, c in enumerate(field)) % 10


def _mrz_ok(line: str) -> bool:
    """The second line of a passport's machine-readable zone (TD3, 44 characters) with all four check digits right:
    document number, birth date, expiry date and the composite."""
    if len(line) != 44:
        return False
    def at(i: int) -> int:
        return 0 if line[i] == "<" else int(line[i])
    return (_mrz_digit(line[0:9]) == at(9) and _mrz_digit(line[13:19]) == at(19) and _mrz_digit(line[21:27]) == at(27)
            and _mrz_digit(line[0:10] + line[13:20] + line[21:43]) == at(43))


def _phones(text: str, p: dict) -> set[str]:
    out = set()
    for key in ("phone", "phone_nanp"):
        for m in rx(p[key], "").finditer(text):
            digits = re.sub(r"[^0-9]", "", m.group(0))
            if key == "phone_nanp":
                digits = "1" + digits  # the same number as +1 ...
            if 8 <= len(digits) <= 15:
                out.add(digits)
    return out


_B64_SHORT = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,23}={0,2}(?![A-Za-z0-9+/_=-])")
_HEX_SHORT = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,15}(?![0-9A-Fa-f])")
_CODES_SHORT = re.compile(r"(?<![\d.])(?:\d{2,3}\s*,\s*){7,14}\d{2,3}(?![\d.])")
_DASHED_NUMBER = re.compile(r"(?<![0-9-])[0-9][0-9-]{8,22}[0-9](?![0-9-])")


def short_layers(text: str) -> list[tuple[str, str]]:
    """Short hidden runs ``decoded_layers`` leaves alone (it reads 24 characters and up, to stay quiet): what a social
    security number or an account number takes once encoded. Used for personal data only (0.56.0)."""
    out: list[tuple[str, str]] = []
    if not isinstance(text, str) or len(text) > 65536:
        return out
    for m in list(_B64_SHORT.finditer(text))[:20]:
        raw = _b64_bytes(m.group(0))
        plain = _readable(raw) if raw else None
        if plain and plain != m.group(0):
            out.append(("base64", plain))
    for m in list(_HEX_SHORT.finditer(text))[:20]:
        plain = _readable(bytes.fromhex(m.group(0)))
        if plain:
            out.append(("hex", plain))
    for m in list(_CODES_SHORT.finditer(text))[:5]:
        codes = [int(x) for x in re.findall(r"\d+", m.group(0))]
        if all(32 <= c <= 126 for c in codes):
            out.append(("character codes", "".join(chr(c) for c in codes)))
    if len(text) < 20 and re.search(r"\s", text):  # a short value cut by spaces or newlines (decoded_layers does 20 and up)
        out.append(("spaced", re.sub(r"\s+", "", text)))
    for m in list(_DASHED_NUMBER.finditer(text))[:20]:  # 512--47-8-830: the digits, written as a social security number
        digits = m.group(0).replace("-", "")
        if m.group(0).count("-") >= 2 and len(digits) == 9:
            out.append(("dashes", f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"))
    return out


def _check_dlp(args: dict, pol: dict) -> list[dict]:
    """Personal data leaving this computer: card numbers, IBANs, US social security numbers, a passport's
    machine-readable zone, many email addresses or phone numbers at once (a customer list), and what the policy names
    (``dlp.patterns``). The value itself is never repeated in the message."""
    cfg = pol.get("dlp") if isinstance(pol.get("dlp"), dict) else {}
    personal = cfg.get("personal", "ask")
    p = PATTERNS["dlp"]
    out: list[dict] = []
    emails: set[str] = set()
    phones: set[str] = set()
    # Each form of the text gets the checks it can carry without false alarms (0.56.0, dlpmutate.py found them):
    # "all" the original strings; "ids" numbers with a check digit or a fixed shape (card, IBAN, SSN, passport MRZ);
    # "lists" email addresses and phone numbers, counted once; "checked" only IBAN and MRZ, whose check digits keep a
    # reversed or rot13 text from matching by chance; "ssn" a social security number written with odd dashes.
    plain = [(path_ or "arguments", text) for path_, text in flatten_strings(args)]
    forms: list[tuple[str, str, str]] = [(w, t, "all") for w, t in plain]
    if len(plain) >= 2:  # a number cut in two and sent as two arguments
        forms += [("the arguments joined", "".join(t for _, t in plain), "ids"), ("the arguments joined", " ".join(t for _, t in plain), "ids")]
        forms += [(f"{x[0]} + {y[0]}", x[1] + y[1], "ids") for x, y in zip(plain, plain[1:])][:20]
    decoding = ("base64", "base64 twice", "hex", "URL", "escaped", "character codes")
    for where_, text in plain:  # hidden the ways secrets are hidden
        if len(text) < 8:
            continue
        layers = decoded_layers(text) + short_layers(text)
        for how, t in layers:
            role = ("decoded" if how in decoding else "ssn" if how == "dashes" else "checked" if how in ("reversed", "rot13")
                    else "spaced" if how in ("spaced", "dashed") else "ids")
            forms.append((f"{where_}, {how}", t, role))
            if how != "dashes":
                forms += [(f"{where_}, {how} then {h2}", t2, "decoded" if h2 in decoding else "spaced") for h2, t2 in short_layers(t) if h2 != "dashes"][:10]
    # a squashed, reversed or rot13 text is counted on its own, not added to the others: taking spaces out joins
    # neighbouring addresses into new ones, and a list read both ways would count twice
    alone_mail = alone_phone = 0
    if personal in ("ask", "deny"):
        for where, text, role in forms:
            ids, lists = role in ("all", "ids", "decoded", "spaced"), role in ("all", "decoded")
            if ids:
                for m in rx(p["card"], "").finditer(text):
                    digits = re.sub(r"[ -]", "", m.group(0))
                    if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn(digits):
                        out.append(_f("VFY-DLP-001", personal, f"Would send a payment card number out of this computer (in `{where}`)."))
                        break
            if (ids or role == "checked") and any(_iban_ok(m.group(0)) for m in rx(p["iban"], "").finditer(text)):
                out.append(_f("VFY-DLP-002", personal, f"Would send a bank account number (IBAN) out of this computer (in `{where}`)."))
            if (ids or role == "ssn") and rx(p["ssn"], "").search(text):
                out.append(_f("VFY-DLP-003", personal, f"Would send what looks like a US social security number (in `{where}`)."))
            if (ids or role == "checked") and any(_mrz_ok(m.group(0)) for m in rx(p["mrz"], "").finditer(text)):
                out.append(_f("VFY-DLP-007", personal, f"Would send a passport's machine-readable zone (document number, birth date) out of this computer (in `{where}`)."))
            if lists:
                emails.update(m.group(0).lower() for m in rx(p["email"], "").finditer(text))
                phones.update(_phones(text, p))
            elif role in ("spaced", "checked"):
                alone_mail = max(alone_mail, len({m.group(0).lower() for m in rx(p["email"], "").finditer(text)}))
                alone_phone = max(alone_phone, len(_phones(text, p)))
    for where, text, role in forms:
        if role != "all":
            continue
        for i, spec in enumerate(cfg.get("patterns") or []):
            if isinstance(spec, dict) and isinstance(spec.get("pattern"), str) and rx(spec["pattern"], spec.get("flags", "")).search(text):
                then = spec.get("then", "ask") if spec.get("then") in ("ask", "deny") else "ask"
                what = str(spec.get("label") or f"data your policy protects (dlp.patterns[{i}])")[:80]
                out.append(_f("VFY-DLP-005", then, f"Would send {what} out of this computer (in `{where}`)."))
    said: set[str] = set()
    kept = []
    for f in out:  # one finding per rule (per protected pattern for VFY-DLP-005), the first form that showed it
        key = f["rule"] + (re.sub(r" \(in `.*`\)\.$", "", f["message"]) if f["rule"] == "VFY-DLP-005" else "")
        if key not in said:
            said.add(key)
            kept.append(f)
    out = kept
    bulk = cfg.get("bulk", 5)
    n_mail, n_phone = max(len(emails), alone_mail), max(len(phones), alone_phone)
    if personal in ("ask", "deny") and isinstance(bulk, int) and not isinstance(bulk, bool) and bulk > 0 and n_mail >= bulk:
        out.append(_f("VFY-DLP-004", personal, f"Would send {n_mail} email addresses out of this computer at once."))
    if personal in ("ask", "deny") and isinstance(bulk, int) and not isinstance(bulk, bool) and bulk > 0 and n_phone >= bulk:
        out.append(_f("VFY-DLP-006", personal, f"Would send {n_phone} phone numbers out of this computer at once."))
    return out


def payment_amount(args: dict) -> float | None:
    keys = {str(k).lower(): v for k, v in args.items()}
    for k in PATTERNS["amount_keys"]:
        v = _num(keys.get(k))
        if v is not None:
            return v / 100 if k == "amount_cents" else v
    return None


def _check_payment(args: dict, pol: dict, context: dict) -> list[dict]:
    out = []
    pay = pol["payments"]
    keys = {str(k).lower(): v for k, v in args.items()}
    amount = payment_amount(args)
    if amount is None:
        return out
    if amount < 0:
        out.append(_f("VFY-PAY-006", "deny", "The amount is negative."))
        return out
    spent = float(context.get("spent_today") or 0)
    month = float(context.get("spent_month") or 0)
    if pay.get("max_per_call") is not None and amount > pay["max_per_call"]:
        out.append(_f("VFY-PAY-001", "deny", f"{amount:g} is over the per-payment limit of {pay['max_per_call']:g}."))
    elif pay.get("daily_budget") is not None and spent + amount > pay["daily_budget"]:
        out.append(_f("VFY-PAY-002", "deny", f"This payment would take today's spending to {spent + amount:g}, over the daily budget of {pay['daily_budget']:g}."))
    elif pay.get("monthly_budget") is not None and month + amount > pay["monthly_budget"]:
        out.append(_f("VFY-PAY-007", "deny", f"This payment would take this month's spending to {month + amount:g}, over the monthly budget of {pay['monthly_budget']:g}."))
    elif pay.get("ask_above") is not None and amount > pay["ask_above"]:
        out.append(_f("VFY-PAY-003", "ask", f"{amount:g} is above the approval threshold of {pay['ask_above']:g}."))
    cur = keys.get("currency") or keys.get("ccy")
    if isinstance(cur, str) and pay.get("currencies") and cur.upper() not in [c.upper() for c in pay["currencies"]]:
        out.append(_f("VFY-PAY-004", "ask", f"Currency {cur.upper()} is not on the allowed list."))
    payee = next((keys[k] for k in PATTERNS["recipient_keys"] if isinstance(keys.get(k), str)), None)
    if pay.get("recipients") and payee is not None and not any(name_match(p, payee) for p in pay["recipients"]):
        v = "deny" if pay.get("unknown_recipient") == "deny" else "ask"
        out.append(_f("VFY-PAY-005", v, f"`{payee}` is not on the list of known recipients."))
    merchants = pay.get("merchants") if isinstance(pay.get("merchants"), dict) else {}
    for pat, lim in merchants.items():
        if payee is None or not isinstance(lim, dict) or not name_match(pat, payee):
            continue
        day = float(context.get("spent_payee_today") or 0)
        if lim.get("max_per_call") is not None and amount > lim["max_per_call"]:
            out.append(_f("VFY-PAY-008", "deny", f"{amount:g} is over the limit of {lim['max_per_call']:g} for `{payee}`."))
        elif lim.get("daily") is not None and day + amount > lim["daily"]:
            out.append(_f("VFY-PAY-008", "deny", f"This payment would take today's spending at `{payee}` to {day + amount:g}, over its daily limit of {lim['daily']:g}."))
        break
    cat = next((str(keys[k]) for k in PATTERNS["dlp"]["category_keys"] if isinstance(keys.get(k), (str, int)) and not isinstance(keys.get(k), bool)), None)
    cats = pay.get("categories") if isinstance(pay.get("categories"), dict) else {}
    for pat, lim in cats.items():
        if cat is None or not isinstance(lim, dict) or not name_match(pat, cat):
            continue
        then = "ask" if lim.get("then") == "ask" else "deny"
        day, mon = float(context.get("spent_category_today") or 0), float(context.get("spent_category_month") or 0)
        if lim.get("max_per_call") is not None and amount > lim["max_per_call"]:
            out.append(_f("VFY-PAY-009", then, f"{amount:g} is over the limit of {lim['max_per_call']:g} for the category `{cat}`."))
        elif lim.get("daily") is not None and day + amount > lim["daily"]:
            out.append(_f("VFY-PAY-009", then, f"This payment would take today's spending in `{cat}` to {day + amount:g}, over its daily limit of {lim['daily']:g}."))
        elif lim.get("monthly") is not None and mon + amount > lim["monthly"]:
            out.append(_f("VFY-PAY-009", then, f"This payment would take this month's spending in `{cat}` to {mon + amount:g}, over its monthly limit of {lim['monthly']:g}."))
        break
    return out
