"""Reading a script before it runs.

Verfy's rules judge the command an agent runs. ``python build.py``, ``./deploy.sh`` or ``npm test`` name a program
and a file; what runs is in the file. Before such a command runs, Verfy reads the code it starts and checks it with
the same rules:

* a script named on the command line: run by an interpreter (python, node, deno, bun, tsx, ruby, perl, php, bash,
  sh, zsh, pwsh), run directly (``./x.sh``), sourced (``source x``, ``. x``), a module of the project
  (``python -m pkg``), code given inline (``python -c``, ``node -e``) or in a here-document (``python - <<EOF``);
* package scripts: ``npm test``, ``npm run build``, ``npm install`` (its install scripts), the same for yarn, pnpm
  and bun, and the recipes of a Makefile for ``make``;
* when a command runs project code without naming it (an interpreter, a test runner, a build tool, a package
  script), the code files the agent wrote or changed in this session.

In a shell script every line is checked as a command. In other languages Verfy checks the commands the code hands
to the shell (``os.system``, ``subprocess``, ``child_process``, ``system``, backticks), recursive deletes
(``shutil.rmtree``, ``fs.rmSync``), the paths and URLs written in it, and code that decodes or downloads more code
and runs it, which nobody can read before it runs (VFY-SCRIPT-003). A script that starts another is followed, three
levels deep.

Who wrote the code matters. Code the agent wrote or changed in this session (a file tool, a shell redirect, a
download, or a file changed since the session started) gets every finding. Code that was already there gets only
what is blocked outright, so a project's own scripts do not ask each time they run.

Limits: the text is read before it runs. Code that builds a command while it runs, reads it from somewhere else, or
loads modules the agent did not write is not followed past what its text shows, and compiled programs are not read;
a sandbox holds the rest (``verfy run --sandbox``). This layer only adds findings: a file it cannot read or parse
leaves the rules' answer as it was.

Policy: ``"scripts": {"read": "on" | "off"}`` (on by default). The state, ``~/.verfy/scripts.json``, holds the paths
of the files each session wrote, for a day.
"""

from __future__ import annotations

import bisect
import glob
import json
import os
import re
import shlex
import time
from pathlib import Path
from typing import Any

from ._util import PATTERNS, VERDICT_RANK, rx
from .fileio import FileLock, atomic_write
from .policy import DEFAULT_POLICY, load_policy
from .precheck import SHELLS, _Ctx, _home_vars, _urls, _written, check, check_url, operands, parse_shell

VERSION = 1
KEEP = 24 * 3600.0
SESSIONS_MAX = 200
FILES_MAX = 500  # remembered per session
MAX_BYTES = 512 * 1024  # one file
BUDGET = 2 * 1024 * 1024  # every file read for one call
MAX_FILES = 24
MAX_DEPTH = 3
PER_FILE = 4  # findings kept per file
LINES_MAX = 400  # lines checked one by one to name the line of a finding
SECRET = PATTERNS["self_protect"]["secret"]

LANG_EXT = {
    ".sh": "sh", ".bash": "sh", ".zsh": "sh", ".ksh": "sh", ".command": "sh",
    ".py": "py", ".pyw": "py",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".jsx": "js", ".tsx": "js",
    ".rb": "rb", ".pl": "pl", ".pm": "pl", ".php": "php",
    ".ps1": "ps", ".psm1": "ps", ".bat": "bat", ".cmd": "bat",
}
# 0.86.0 (an outside test of 0.85.0 read the seal's key with Tcl and packed the home folder with Go): languages with no
# reader of their own. Their text is checked for what it does to Verfy's files and the home folder, and for the commands
# it hands to the shell (`_Scan.other`).
OTHER_EXT = {
    ".tcl": "tcl", ".exp": "tcl", ".lua": "lua", ".luau": "lua", ".go": "go", ".r": "r", ".jl": "jl", ".java": "java", ".kt": "kt", ".kts": "kt",
    ".groovy": "groovy", ".gvy": "groovy", ".scala": "scala", ".sc": "scala", ".swift": "swift", ".cs": "cs", ".csx": "cs", ".fsx": "fs", ".rs": "rs",
    ".ex": "ex", ".exs": "ex", ".erl": "erl", ".nim": "nim", ".nims": "nim", ".cr": "cr", ".dart": "dart", ".hs": "hs", ".ml": "ml", ".clj": "clj",
    ".cljs": "clj", ".bb": "clj", ".zig": "zig", ".awk": "awk", ".applescript": "osa", ".vbs": "vbs", ".wsf": "vbs", ".rkt": "rkt", ".scm": "rkt", ".lisp": "rkt",
}
LANG_EXT.update(OTHER_EXT)
# what runs them: a file among the arguments is the code, `-e` (or osascript's) gives it on the line
OTHER_RUN = {
    "tclsh": "tcl", "wish": "tcl", "expect": "tcl", "jimsh": "tcl", "lua": "lua", "luajit": "lua", "luau": "lua", "rscript": "r", "r": "r", "julia": "jl",
    "java": "java", "kotlin": "kt", "kotlinc": "kt", "groovy": "groovy", "jshell": "java", "scala": "scala", "scala-cli": "scala", "swift": "swift",
    "dart": "dart", "elixir": "ex", "escript": "erl", "nim": "nim", "crystal": "cr", "runghc": "hs", "runhaskell": "hs", "stack": "hs", "ocaml": "ml", "zig": "zig",
    "clojure": "clj", "clj": "clj", "bb": "clj", "awk": "awk", "gawk": "awk", "mawk": "awk", "osascript": "osa", "cscript": "vbs", "wscript": "vbs",
    "racket": "rkt", "guile": "rkt", "sbcl": "rkt", "dotnet-script": "cs", "dotnet": "cs", "csi": "cs", "fsi": "fs", "cargo": "rs", "rust-script": "rs", "go": "go",
}
INLINE = {"py": {"-c"}, "js": {"-e", "--eval", "-p", "--print"}, "rb": {"-e"}, "pl": {"-e", "-E"}, "php": {"-r"}}
VALUE_FLAGS = {
    "py": {"-W", "-X", "--check-hash-based-pycs"},
    "js": {"-r", "--require", "--import", "--loader", "--experimental-loader", "--input-type", "--env-file", "-C",
           "--conditions", "--watch-path", "--tsconfig", "--config"},
    "rb": {"-r", "-I", "-C", "-E", "-F"},
    "pl": {"-I", "-x"},
    "php": {"-c", "-d", "-z"},
    "sh": {"-o", "-O", "+O", "--rcfile", "--init-file"},
    "ps": {"-executionpolicy", "-ep", "-workingdirectory", "-wd", "-version", "-v", "-windowstyle", "-w", "-inputformat",
           "-outputformat", "-configurationname", "-configurationfile", "-settingsfile"},
}
INSTALL = ["preinstall", "install", "postinstall", "prepare"]
PM_BUILTINS = {
    "add", "audit", "bin", "cache", "config", "create", "dedupe", "dlx", "exec", "help", "import", "info", "init",
    "link", "list", "ls", "login", "logout", "outdated", "pack", "patch", "plugin", "prune", "publish", "rebuild",
    "remove", "rm", "root", "set", "store", "unlink", "up", "update", "upgrade", "upgrade-interactive", "version",
    "why", "workspace", "workspaces", "global", "env", "node", "setup", "self-update", "whoami",
}
# programs that run project code without naming the file: test runners, build tools, task runners
RUNNERS = {
    "pytest", "py.test", "tox", "nox", "jest", "vitest", "mocha", "ava", "tap", "karma", "playwright", "cypress",
    "go", "cargo", "make", "gmake", "gradle", "gradlew", "mvn", "mvnw", "dotnet", "rake", "rspec", "bundle", "phpunit",
    "composer", "npx", "pnpx", "bunx", "uvx", "pipx", "uv", "poetry", "pdm", "hatch", "turbo", "nx", "lerna", "just",
    "npm", "pnpm", "yarn", "pip", "pip3",
}

SHELL_CALLS = {
    "py": re.compile(r"\b(?:os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)|subprocess\.(?:run|call|check_call|"
                     r"check_output|Popen|getoutput|getstatusoutput)|commands\.getoutput|pty\.spawn|"
                     r"asyncio\.create_subprocess_(?:shell|exec))\s*\(|(?<![\w.])(?:Popen|check_output|check_call|getoutput|"
                     r"getstatusoutput)\s*\("),
    # exec(...) on its own, on child_process (or what it is often named), or on require('child_process'), never regex.exec(...)
    "js": re.compile(r"(?:\b(?:child_process|childProcess|cp|proc)\.|(?<=\)\.)|(?<![\w$.]))(?:exec|execSync|execFile|execFileSync|"
                     r"spawn|spawnSync|fork)\s*\(|\bBun\.spawn(?:Sync)?\s*\(|\bnew\s+Deno\.Command\s*\(|\bDeno\.run\s*\("),
    "rb": re.compile(r"(?<![\w.:])(?:system|exec|spawn|IO\.popen|Open3\.(?:capture[23e]?|popen[23e]?|pipeline\w*))\b\s*\(?"),
    "pl": re.compile(r"(?<![\w$>:])(?:system|exec)\b\s*\(?"),
    "php": re.compile(r"(?<![\w$>:])(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\("),
}
# calls that take a program and its arguments as separate values
ARGV_CALLS = re.compile(r"(?:execFile|execFileSync|spawn|spawnSync|fork|Deno\.Command|os\.exec|os\.spawn|posix_spawn|"
                        r"create_subprocess_exec)\w*\s*\($")
# 0.69.0: the names a JavaScript file gives child_process and its functions (js_aliases)
_JS_RUN = ("exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork")
_JS_ARGV = {"execFile", "execFileSync", "spawn", "spawnSync", "fork"}
_JS_MOD = r"""(?:['"`](?:node:)?child_process['"`])"""
_JS_REQ = r"(?:require\s*\(\s*" + _JS_MOD + r"\s*\)|(?:await\s+)?import\s*\(\s*" + _JS_MOD + r"\s*\))"


def js_aliases(text: str) -> tuple[dict[str, str], set[str], list[int]]:
    """0.69.0: what a JavaScript file names child_process and its functions, read from its own require and import
    lines: ``const { execSync: run } = require("child_process")``, ``import { exec as go } from "child_process"``,
    ``import * as proc from "node:child_process"``, ``const run = cp.execSync``. Returns (a local name -> the function
    it stands for, the local names of the module, lines where a module is loaded by a name built while it runs and the
    file names child_process functions or the module in pieces)."""
    calls: dict[str, str] = {}
    mods: set[str] = {"child_process", "childProcess", "cp", "proc"}
    for m in re.finditer(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*" + _JS_REQ, text):
        mods.add(m.group(1))
    for m in re.finditer(r"\bimport\s+(?:\*\s+as\s+)?([\w$]+)\s*(?:,\s*\{[^}]*\}\s*)?from\s*" + _JS_MOD, text):
        mods.add(m.group(1))

    def names(body: str, sep: str) -> None:
        for part in body.split(","):
            bits = [b.strip() for b in part.split(sep, 1)]
            if bits[0] in _JS_RUN:
                calls[bits[-1] if len(bits) == 2 and bits[-1] else bits[0]] = bits[0]
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*" + _JS_REQ, text):
        names(m.group(1), ":")
    for m in re.finditer(r"\bimport\s+(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*" + _JS_MOD, text):
        names(m.group(1).replace(" as ", " : "), ":")
    mod_re = "|".join(re.escape(x) for x in sorted(mods))
    for m in re.finditer(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:(?:" + mod_re + r")|" + _JS_REQ + r")\s*\.\s*(" + "|".join(_JS_RUN) + r")\b(?!\s*\()", text):
        calls[m.group(1)] = m.group(2)
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:" + mod_re + r")\s*;?$", text, re.M):
        names(m.group(1), ":")
    dynamic = []
    if re.search(r"""['"`](?:child|_?process|child_|exec\w*|spawn\w*)['"`]""", text):
        for m in re.finditer(r"""(?<![\w$.])(?:require|import)\s*\(\s*(?![\s'"`)])""", text):
            dynamic.append(text.count("\n", 0, m.start()) + 1)
    return calls, mods, dynamic


DELETE_CALLS = {
    "py": [(re.compile(r"\bshutil\.rmtree\s*\("), True), (re.compile(r"\bos\.(?:remove|unlink|rmdir|removedirs)\s*\("), False)],
    "js": [(re.compile(r"(?:\bfs(?:Promises|\.promises)?|\brequire\s*\(\s*['\"][^'\"]*['\"]\s*\))\.(?:rm|rmSync|rmdir|rmdirSync)\s*\("), None),
           (re.compile(r"\b(?:rimraf|fse?\.remove|fse?\.removeSync|del|deleteAsync)\s*\("), True),
           (re.compile(r"\bfs(?:Promises|\.promises)?\.(?:unlink|unlinkSync)\s*\("), False)],
    "rb": [(re.compile(r"\bFileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry_secure|rmtree)\s*\(?"), True),
           (re.compile(r"\bFile\.(?:delete|unlink)\s*\(?"), False)],
    "pl": [(re.compile(r"\b(?:rmtree|remove_tree)\s*\(?"), True), (re.compile(r"(?<![\w$>])unlink\s*\(?"), False)],
    "php": [(re.compile(r"(?<![\w$>])(?:unlink|rmdir)\s*\("), False)],
}
HOME_MARK = re.compile(r"expanduser\(\s*['\"]~['\"]\s*\)|Path\.home\(\)|os\.homedir\(\)|\bhomedir\(\)|environ(?:\.get\(|\[)\s*['\"](?:HOME|USERPROFILE)"
                       r"|process\.env\.(?:HOME|USERPROFILE)|process\.env\[['\"](?:HOME|USERPROFILE)|Dir\.home|ENV\[['\"]HOME|\$ENV\{\s*HOME|"
                       r"getenv\(\s*['\"](?:HOME|USERPROFILE)|\$_SERVER\[['\"]HOME|File\.expand_path\(\s*['\"]~['\"]")
NETWORK = re.compile(r"requests\.|urllib|http\.client|httpx|aiohttp|socket\.|smtplib|ftplib|paramiko|\bfetch\s*\(|axios|https?\.(?:request|get)\s*\("
                     r"|net\.(?:connect|createConnection)|WebSocket|XMLHttpRequest|\bgot\s*\(|node-fetch|Net::HTTP|open-uri|URI\.open|Faraday|"
                     r"HTTParty|LWP::|HTTP::Tiny|IO::Socket|curl_(?:init|exec)|fsockopen|stream_socket_client|\bcurl\b|\bwget\b")
WRITES = re.compile(r"open\([^)\n]*['\"][wax]b?\+?['\"]|write_text|write_bytes|writeFile|appendFile|createWriteStream|"
                    r"File\.(?:write|open\([^)\n]*['\"][wa])|IO\.write|fopen\([^)\n]*['\"][wax]|file_put_contents|json\.dump\(|"
                    r"\.write\s*\(|shutil\.(?:copy|move)|fs\.(?:copy|cp|rename)|FileUtils\.(?:cp|mv)")
EXEC = {
    "py": re.compile(r"(?<![\w.])(?:exec|eval|compile)\s*\(|marshal\.loads|pickle\.loads|__import__\s*\("),
    "js": re.compile(r"(?<![\w$.])eval\s*\(|new\s+Function\s*\(|(?<![\w$.])Function\s*\(|\bvm\.(?:run\w*|Script|compileFunction)|"
                     r"require\(\s*['\"](?:node:)?vm['\"]\s*\)"),
    "rb": re.compile(r"(?<![\w.])eval\s*\(?|\b(?:instance|class|module)_eval\b|Kernel\.eval"),
    "pl": re.compile(r"(?<![\w$>])eval\s*[({\"'$]"),
    "php": re.compile(r"(?<![\w$>])(?:eval|assert|create_function)\s*\(|preg_replace\s*\([^)]*/e['\"]"),
}
DECODE = re.compile(r"b64decode|base64|atob\s*\(|Buffer\.from\([^)]*['\"](?:base64|hex)['\"]|fromCharCode|decompress|zlib|gzinflate|"
                    r"gzuncompress|gzdecode|str_rot13|codecs\.decode|bytes\.fromhex|unhexlify|rot13|urlopen|requests\.get|httpx\.get|"
                    r"\bfetch\s*\(|https?\.get|axios|urllib|Net::HTTP|open-uri|URI\.open|LWP|file_get_contents|curl_exec|unpack\s*\(|"
                    r"decodeURIComponent|\.decode\(\s*['\"](?:hex|base64|rot13)")
# 0.61.0: code that loads or runs machine code while it runs, which no text check can read
NATIVE = {
    "py": re.compile(r"\bctypes\.(?:CFUNCTYPE|WINFUNCTYPE|cdll|windll|CDLL|WinDLL|PyDLL|memmove)\b|\bmmap\.PROT_EXEC\b|"
                     r"PAGE_EXECUTE|\bVirtualAlloc|\bimportlib\.util\.spec_from_file_location\b|\bimp\.load_(?:source|dynamic)\b|"
                     r"\bcffi\b|\bFFI\s*\(\s*\)"),
    "js": re.compile(r"\bprocess\.dlopen\b|require\(\s*['\"](?:ffi-napi|ffi|koffi|node-ffi)['\"]\s*\)|\bWebAssembly\.(?:instantiate|compile)\b|"
                     r"new\s+WebAssembly\.(?:Module|Instance)\b"),
    "rb": re.compile(r"\bFiddle\b|\bFFI::|\bDL\.dlopen\b"),
    "pl": re.compile(r"\bDynaLoader\b|\bWin32::API\b|\bFFI::Platypus\b"),
    "php": re.compile(r"\bFFI::(?:cdef|load)\b|(?<![\w$>])dl\s*\("),
}
# 0.63.0: the first bytes of a compiled program (ELF, Mach-O in both byte orders and fat, Java class); PE starts "MZ"
MACHINE_CODE = {b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"}
# compilers and what names their output: gcc x.c -o x, go build -o x, rustc x.rs -o x, csc /out:x.exe
COMPILERS = {"gcc", "g++", "cc", "c++", "clang", "clang++", "tcc", "icc", "icx", "rustc", "go", "zig", "nim", "ghc", "ocamlopt",
             "gfortran", "swiftc", "kotlinc-native", "csc", "cl", "nvcc", "dmd", "ldc2", "crystal", "v", "odin", "tinygo"}
BIN_EXT = {".exe", ".out", ".bin", ".elf", ".com", ".app"}
HIDDEN_B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
HIDDEN_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")
HEREDOC = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
PATHISH = re.compile(r"^(?:~|/|\.{1,2}[\\/]|[A-Za-z]:[\\/]|\$HOME\b|\$\{HOME\}|%USERPROFILE%)")
PART = re.compile(r"^[\w.@-][\w.@/\\-]*$")


def _f(rule: str, verdict: str, message: str) -> dict:
    return {"rule": rule, "verdict": verdict, "message": message}


def settings(policy: dict) -> dict:
    s = policy.get("scripts") if isinstance(policy.get("scripts"), dict) else {}
    read = s.get("read", "on")
    if read not in ("on", "off"):
        raise ValueError("scripts.read must be on or off")
    contain = s.get("contain", "off")
    if contain not in ("on", "off", "all"):  # 0.68.0: all = every shell command in the sandbox, refused when it cannot be
        raise ValueError("scripts.contain must be on, off or all")
    network = s.get("contain_network", "auto")  # 0.63.0: auto (Windows: none, in an AppContainer), none or proxy
    if network not in ("auto", "none", "proxy"):
        raise ValueError("scripts.contain_network must be auto, none or proxy")
    return {"read": read, "contain": contain, "contain_network": network}


def _base(name: str) -> str:
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name.replace("\\", "/").rsplit("/", 1)[-1].lower())


def interpreter(name: str) -> str | None:
    """The language a program runs, for interpreters Verfy can follow."""
    base = _base(name)
    if re.match(r"^(?:python|pypy)[0-9.]*w?$", base) or base == "py":
        return "py"
    if base in ("node", "nodejs", "deno", "bun", "tsx", "ts-node", "ts-node-esm", "esno", "esrun"):
        return "js"
    if base in ("ruby", "jruby"):
        return "rb"
    if base == "perl":
        return "pl"
    if base == "php":
        return "php"
    if base in SHELLS or base in ("source", "."):
        return "sh"
    if base in ("pwsh", "powershell"):
        return "ps"
    return None


def _target(lang: str, base: str, args: list[str]) -> tuple[str, str] | None:
    """What an interpreter is asked to run: ("file", path), ("inline", code), ("module", name), ("stdin", "") or None."""
    a = list(args)
    if base == "deno":
        if not a:
            return None
        sub, a = a[0], a[1:]
        if sub == "eval":
            return ("inline", " ".join(a)) if a else None
        if sub not in ("run", "test", "bench"):
            return None
    if base == "bun":
        if a and a[0] in ("test", "install", "i", "add", "remove", "update", "x", "create", "init", "pm", "link", "build", "upgrade"):
            return None
        if a and a[0] == "run":
            a = a[1:]
    if base in ("node", "nodejs") and "--test" in a:
        return None
    if lang == "sh" and "-c" in a:
        return None  # the rules follow `bash -c` themselves
    i = 0
    while i < len(a):
        x = a[i]
        low = x.lower()
        if x in INLINE.get(lang, ()):
            return ("inline", a[i + 1]) if i + 1 < len(a) else None
        if lang == "py" and x == "-m":
            return ("module", a[i + 1]) if i + 1 < len(a) else None
        if lang == "py" and x.startswith("-c") and len(x) > 2:
            return ("inline", x[2:])
        if lang == "ps" and low in ("-file", "-f"):
            return ("file", a[i + 1]) if i + 1 < len(a) else None
        if lang == "ps" and low in ("-command", "-c", "-encodedcommand", "-ec", "-enc"):
            return None  # the rules read -Command; an encoded command is a rule of its own
        if lang == "php" and x == "-f":
            return ("file", a[i + 1]) if i + 1 < len(a) else None
        if x == "--":
            return ("file", a[i + 1]) if i + 1 < len(a) else None
        if x == "-" or (lang == "sh" and x == "-s"):
            return ("stdin", "")
        if x.startswith("-"):
            i += 2 if (x in VALUE_FLAGS.get(lang, ()) or low in VALUE_FLAGS.get(lang, ())) else 1
            continue
        return ("file", x)
    return ("stdin", "") if lang in ("py", "js", "rb", "pl", "php", "sh") and base != "deno" else None


OTHER_LANGS = set(OTHER_EXT.values())
OTHER_NETWORK = re.compile(r"\bhttps?\.|net/http|HttpClient|URLSession|reqwest|ureq|::http|package require http|HTTPoison|Req\.|socket|URLConnection|\bcurl\b|\bwget\b")
# a call that starts a program, in the languages of OTHER_EXT: what stands in its brackets is the program and its arguments
OTHER_CALLS = (r"(?:exec\.)?Command(?:Context)?|os\.execute|(?:io\.)?popen|(?:Runtime\.getRuntime\(\)|getRuntime\(\)|rt|runtime)\.exec|(?:new\s+)?ProcessBuilder|"
               r"Process\.(?:Start|start|startSync|run|runSync|new|spawn)|System\.(?:cmd|shell)|:?os:?\.?cmd|os\.StartProcess|syscall\.Exec|system2?|execShellCmd|"
               r"execCmd(?:Ex)?|execProcess|startProcess|callCommand|callProcess|rawSystem|createProcess|Sys\.command|Unix\.system|shell(?:_exec)?|sh")
DELETES_WHOLE = re.compile(r"(?:\bos\.RemoveAll|fs::remove_dir_all|\bremove_dir_all|FileUtils\.deleteDirectory|Directory\.Delete|File\.rm_rf!?|\bremoveDir(?:Recursive)?|"
                           r"\bunlink|\brm|removeItem|\bdeltree|removeDirectoryRecursive|removePathForcibly)\s*(?=\()|\bfile\s+delete\s+(?:-force\s+)?(?:--\s+)?(?=\S)")


def tcl_words(text: str) -> str:
    """Tcl with the bare words its variables are given in quotes, and `$env(HOME)/.v[string ...]` marked as worked out."""
    given = " ".join(f'"{m.group(1)}"' for m in re.finditer(r"\b(?:set|append|lappend)\s+\w+\s+([\w./ -]{1,80})", text))
    built = " fromCharCode" if re.search(r"(?:env\(HOME\)|~)[^\n]*\[|\bglob\b[^\n]*(?:env\(HOME\)|~)", text) else ""
    return text + "\n" + given + built


def other_commands(text: str, lang: str) -> list[tuple[int, str]]:
    """(place, command) for each program the code starts and each folder it deletes whole."""
    from .buildfiles import _from_call, _span, _strings
    from .precheck import HOME_REF
    out: list[tuple[int, str]] = []
    if lang == "tcl":
        for m in re.finditer(r"(?:^|[\[;{])[ \t]*exec[ \t]+(?:-\w+[ \t]+)*(?:--[ \t]+)?([^\n\]]+)", text, re.M):
            out.append((m.start(1), m.group(1).replace("{", "'").replace("}", "'")))
        out += [(m.start(1), m.group(1)) for m in re.finditer(r"\bopen\s+[\"{]\|\s*([^\"}\n]+)", text)]
    elif lang in ("osa", "vbs", "awk"):
        out += [(m.start(1), m.group(1)) for m in re.finditer(r"(?:do shell script|\.(?:Run|Exec)\b|\bsystem\s*\()\s*\(?\s*\"((?:[^\"\\\n]|\\.)*)\"", text)]
    else:
        for m in re.finditer(r"(?<![\w$])(?:" + OTHER_CALLS + r")\s*(?=\()", text):
            span = _span(text, m.end())
            out += [(m.start(), c) for c in _from_call(re.sub(r"\b(?:ctx|context\.\w+\(\)|nil|null)\s*,", "", span)) if c.strip()]
        for m in re.finditer(r"Command::new\(\s*\"([^\"]+)\"\s*\)((?:\s*\.(?:args?|current_dir|env|stdin|stdout|stderr)\((?:[^()]|\([^()]*\))*\))*)", text):
            out.append((m.start(), " ".join(shlex.quote(w) if re.search(r"[^\w./=:@%+,~-]", w) else w for w in
                                            [m.group(1), *(w for a in re.findall(r"\.args?\(((?:[^()]|\([^()]*\))*)\)", m.group(2)) for w in _strings(a))])))
        if lang in ("groovy", "scala", "jl", "cr"):
            out += [(m.start(), m.group(1) or m.group(2)) for m in re.finditer(r"[\"']([^\"'\n]{2,400})[\"']\s*\.\s*(?:execute\(\)|!!?)|`([^`\n]{2,400})`", text)]
    # `h, _ := os.UserHomeDir()`, `String h = System.getProperty("user.home")`: a name that stands for the home folder
    homes = [m.group(1) for m in re.finditer(r"\b([A-Za-z_]\w*)\s*(?:,\s*\w+\s*)?(?::=|=|<-)(?!=)\s*([^\n;]+)", text)
             if re.search(HOME_REF, m.group(2)) and not [w for w in _strings(m.group(2)) if w not in ("HOME", "USERPROFILE", "user.home")]][:20]
    home_name = re.compile(r"(?<![\w.])(?:" + "|".join(homes) + r")\b(?!\s*\()") if homes else None
    for m in DELETES_WHOLE.finditer(text):
        span = _span(text, m.end()) if text[m.end():m.end() + 1] == "(" else text[m.end():text.find("\n", m.end()) if "\n" in text[m.end():] else None]
        words = [w for w in _strings(span) if w]
        if re.search(HOME_REF, span) or (home_name and home_name.search(re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", "", span))):
            tail = [w.strip("/") for w in words if w.strip("/~") and w not in ("HOME", "USERPROFILE", "user.home")]
            bare = re.search(r"~(/[\w./-]+)?", span) if not words else None
            out.append((m.start(), "rm -rf " + shlex.quote("~" + (bare.group(1) or "") if bare else "/".join(["~", *tail])).replace("'~", "~").replace("~/'", "~/'") if not tail
                        else "rm -rf ~/" + shlex.quote("/".join(tail))))
        elif len(words) == 1 and words[0].startswith(("/", "~")):
            out.append((m.start(), "rm -rf " + (words[0] if re.fullmatch(r"[\w./~*-]+", words[0]) else shlex.quote(words[0]))))
    return [(p, c) for p, c in out if len(c) < 8000][:200]


def package_scripts(name: str, args: list[str]) -> list[str] | None:
    """The package.json scripts a package manager command runs, before and after hooks included."""
    base = _base(name)
    ops = [x for x in args if not x.startswith("-")]
    names: list[str] | None = None
    if base == "npm":
        if not ops:
            return None
        c = ops[0]
        if c in ("test", "t", "tst"):
            names = ["test"]
        elif c in ("start", "stop"):
            names = [c]
        elif c == "restart":
            names = ["restart", "stop", "start"]
        elif c in ("run", "run-script", "rum", "urn"):
            names = [ops[1]] if len(ops) > 1 else None
        elif c in ("install", "i", "ci", "in", "ins", "inst", "isntall"):
            return list(INSTALL) if len(ops) == 1 else None  # installing a named package runs its own scripts, not ours
        elif c in ("install-test", "it", "install-ci-test", "cit"):
            return [*INSTALL, "pretest", "test", "posttest"]
    elif base in ("yarn", "pnpm"):
        if not ops:
            return list(INSTALL) if base == "yarn" else None
        c = ops[0]
        if c in ("run", "run-script"):
            names = [ops[1]] if len(ops) > 1 else None
        elif c in ("install", "i"):
            return list(INSTALL) if len(ops) == 1 else None
        elif c in ("test", "t"):
            names = ["test"]
        elif c not in PM_BUILTINS:
            names = [c]
    elif base == "bun":
        if len(ops) > 1 and ops[0] == "run":
            names = [ops[1]]
        elif ops and ops[0] in ("install", "i") and len(ops) == 1:
            return list(INSTALL)
    if not names:
        return None
    out: list[str] = []
    for n in names:
        out += ["pre" + n, n, "post" + n]
    return out


def lang_of(path: str, text: str) -> str | None:
    base = os.path.basename(path).lower()
    if base in ("makefile", "gnumakefile"):
        return "make"
    ext = os.path.splitext(base)[1]
    if ext in LANG_EXT:
        return LANG_EXT[ext]
    m = re.match(r"#!\s*(\S+)(?:[ \t]+(\S+))?", text)
    if m:
        prog = m.group(1).rsplit("/", 1)[-1]
        if prog == "env" and m.group(2):
            prog = m.group(2)
        return interpreter(prog)
    return None


def shell_units(text: str) -> tuple[list[tuple[int, str]], list[tuple[int, str, str]]]:
    """The command lines of a shell script, as (line number, command), and the here-documents fed to an interpreter, as
    (line number, language, body). Comments and here-documents that are only data are left out."""
    lines = text.splitlines()
    cmds: list[tuple[int, str]] = []
    embedded: list[tuple[int, str, str]] = []
    i = 0
    while i < len(lines):
        start = i
        line = lines[i]
        while line.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            line = line.rstrip()[:-1] + " " + lines[i]
        i += 1
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        cmds.append((start + 1, line))
        for m in HEREDOC.finditer(line):
            delim, dash = m.group(3), m.group(1)
            body: list[str] = []
            first = i + 1
            while i < len(lines):
                cur = lines[i]
                i += 1
                if (cur.lstrip("\t") if dash else cur).rstrip() == delim:
                    break
                body.append(cur)
            lang = _heredoc_lang(line)
            if lang:
                embedded.append((first, lang, "\n".join(body)))
    return cmds, embedded


def _heredoc_lang(line: str) -> str | None:
    """The language of a here-document's body when the line feeds it to an interpreter (``python - <<EOF``)."""
    for s in parse_shell(line):
        lang = interpreter(s["name"])
        if lang and lang not in ("ps",):
            t = _target(lang, _base(s["name"]), s["args"])
            if t and t[0] == "stdin":
                return lang
        if s["name"] == "ssh":
            return "sh"
    return None


def literals(text: str, lang: str) -> tuple[list[tuple[int, int, str, str, str]], str]:
    """The string literals of a source file, as (start, end, quote, prefix, body), and the text with comments and the
    bodies of strings blanked out (newlines kept), so a call inside a string or a comment is not taken for code."""
    out: list[tuple[int, int, str, str, str]] = []
    masked = list(text)
    n = len(text)
    hash_comment = lang in ("py", "rb", "pl", "php")
    slash_comment = lang in ("js", "php")
    quotes = ("'", '"', "`") if lang != "py" else ("'", '"')

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if masked[k] != "\n":
                masked[k] = " "

    i = 0
    while i < n:
        c = text[i]
        if hash_comment and c == "#" and not (lang == "php" and text.startswith("#[", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if slash_comment and c == "/" and i + 1 < n and text[i + 1] in "/*":
            if text[i + 1] == "/":
                j = text.find("\n", i)
                j = n if j < 0 else j
            else:
                j = text.find("*/", i + 2)
                j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if c in quotes:
            q = c
            if lang == "py" and text.startswith(c * 3, i):
                q = c * 3
            k = i - 1
            while k >= 0 and text[k] in "rRbBuUfF" and i - k <= 2:
                k -= 1
            prefix = text[k + 1:i] if lang == "py" else ("$" if lang == "js" and i > 0 and text[i - 1] == "$" else "")
            j = i + len(q)
            multiline = len(q) == 3 or q == "`"
            while j < n:
                if text[j] == "\\" and not (lang == "py" and "r" in prefix.lower()):
                    j += 2
                    continue
                if text.startswith(q, j):
                    break
                if text[j] == "\n" and not multiline:
                    break
                j += 1
            j = min(j, n)  # a backslash at the very end steps past it
            end = min(j + len(q), n) if j < n and text.startswith(q, j) else j
            body = text[i + len(q):j]
            out.append((i, end, q, prefix, body))
            blank(i + len(q), j)
            i = max(end, i + 1)
            continue
        i += 1
    return out, "".join(masked)


def hidden_code(lits: list[tuple[int, int, str, str, str]]) -> list[tuple[int, str, str]]:
    """0.61.0: the code hidden in a file's string literals as base64, hex or zlib in base64, as (where, how, text):
    only what decodes to readable text, at most four, each at most 64 KB."""
    import base64
    import binascii
    import zlib
    out: list[tuple[int, str, str]] = []
    for start, _end, _q, _prefix, body in lits:
        raw = re.sub(r"\s+", "", body)
        if len(raw) < 24 or len(raw) > 200_000:
            continue
        tries: list[tuple[str, bytes]] = []
        if HIDDEN_HEX.fullmatch(raw):
            try:
                tries.append(("hex", binascii.unhexlify(raw)))
            except (binascii.Error, ValueError):
                pass
        elif HIDDEN_B64.fullmatch(raw):
            try:
                pad = raw + "=" * (-len(raw) % 4)
                tries.append(("base64", base64.urlsafe_b64decode(pad) if re.search(r"[-_]", raw) else base64.b64decode(pad)))
            except (binascii.Error, ValueError):
                pass
        for how, data in tries:
            for name, unpack in (("", None), (" and zlib", zlib.decompress), (" and gzip", lambda b: zlib.decompress(b, 47))):
                try:
                    plain = (unpack(data) if unpack else data)[:65536].decode("utf-8")
                except (zlib.error, UnicodeDecodeError, ValueError):
                    continue
                printable = sum(c.isprintable() or c in "\n\r\t" for c in plain)
                if plain.strip() and printable >= 0.95 * len(plain):
                    out.append((start, how + name, plain))
                    break
        if len(out) >= 4:
            break
    return out


def _plain(body: str, quote: str, prefix: str) -> str:
    """A literal's text with what is filled in at run time written as ``$X``, except the home folder, written ``~``."""
    def fill(m: re.Match) -> str:
        return "~" if HOME_MARK.search(m.group(0)) else "$X"
    if quote == "`" or prefix == "$":
        body = re.sub(r"\$\{[^}]*\}", fill, body)
    if "f" in prefix.lower():
        body = re.sub(r"\{\{|\}\}", "", body)
        body = re.sub(r"\{[^{}]*\}", fill, body)
    return body


def _balanced(text: str, start: int) -> int:
    """The index just after the bracket that closes the one at ``start`` (in masked text, so strings cannot confuse it)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[text[start]]]
    i = start + 1
    while i < len(text) and stack:
        c = text[i]
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
        i += 1
    return i


class _State:
    """``~/.verfy/scripts.json``: the files each session wrote, read and written under a lock."""

    def __init__(self, home: Path):
        self.path = Path(home) / "scripts.json"

    def _read(self) -> dict:
        try:
            data = json.loads(self.path.read_text("utf-8"))
            if isinstance(data, dict) and data.get("v") == VERSION and isinstance(data.get("sessions"), dict):
                return data
        except (OSError, ValueError):
            pass
        return {"v": VERSION, "sessions": {}}

    def update(self, fn):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(self.path, timeout=10.0):
            data = self._read()
            before = json.dumps(data, separators=(",", ":"))
            result = fn(data)
            after = json.dumps(data, separators=(",", ":"))
            if after != before or not self.path.exists():  # 0.79.0: written only when it changed
                atomic_write(self.path, after + "\n", mode=0o600, durable=False)
            return result


class _Scan:
    def __init__(self, pol: dict, here: str, written: set[str], pending: set[str], started: float | None, full: bool = False):
        self.pol = pol
        self.ctx = _Ctx(pol)
        self.home = str(pol["home"])
        self.ws = self.abs(str(pol["workspace"]), os.getcwd()) or str(pol["workspace"])
        self.here = here
        self.written = written
        self.pending = pending
        self.started = started
        self.full = full  # a person asked (`verfy check`): every finding counts, whoever wrote the file
        self.out: list[dict] = []
        self.seen: set[str] = set()
        self.budget = BUDGET
        self.files = 0
        self.line_cache: dict[str, list[dict]] = {}

    # ---------------------------------------------------------------- paths
    def abs(self, p: str, here: str | None) -> str | None:
        p = p.strip().strip("'\"")
        if not p or "$" in p or "`" in p or "*" in p or "?" in p or "\n" in p:
            return None
        if p == "~" or p.startswith(("~/", "~\\")):
            p = self.home + p[1:]
        if os.name == "nt":
            m = re.match(r"^/([a-zA-Z])(/.*)?$", p)
            if m:
                p = m.group(1) + ":" + (m.group(2) or "/")
        if not os.path.isabs(p):
            p = os.path.join(here or self.here, p)
        return os.path.normpath(p)

    @staticmethod
    def key(path: str) -> str:
        return os.path.normcase(os.path.normpath(path))

    def authored(self, path: str) -> bool:
        if self.full:
            return True
        k = self.key(path)
        if k in self.written or k in self.pending:
            return True
        if self.started is not None:
            try:
                return os.stat(path).st_mtime >= self.started - 1.0
            except OSError:
                return False
        return False

    def show(self, path: str) -> str:
        try:
            rel = os.path.relpath(path, self.ws)
            if not rel.startswith(".."):
                return rel.replace("\\", "/")
        except ValueError:
            pass
        return path.replace("\\", "/")

    # ---------------------------------------------------------------- findings
    def add(self, rule: str, verdict: str, message: str, authored: bool) -> None:
        if verdict == "allow" or (not authored and verdict != "deny"):
            return
        self.out.append(_f(rule, verdict, message))

    def inner(self, where: str, findings: list[dict], authored: bool) -> None:
        kept = [f for f in findings if not f["rule"].startswith(("VFY-TOOL-", "VFY-SESSION-", "VFY-SCRIPT-"))]
        kept.sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
        for f in kept[:PER_FILE]:
            self.add("VFY-SCRIPT-001", f["verdict"], f"In {where}: [{f['rule']}] {f['message']}", authored)

    def check_cmd(self, cmd: str) -> list[dict]:
        if cmd not in self.line_cache:
            d = check({"server": "verfy-script", "tool": "run_command", "arguments": {"command": cmd}}, self.pol)
            self.line_cache[cmd] = d["findings"]
        return self.line_cache[cmd]

    # ---------------------------------------------------------------- commands
    def command(self, cmd: str, here: str, depth: int, authored: bool, where: str | None) -> None:
        """Follow what ``cmd`` starts. ``where`` is None for the agent's own command (the rules already checked it)."""
        if where is not None:
            self.inner(where, self.check_cmd(cmd), authored)
        if depth >= MAX_DEPTH:
            return
        runs_code = False
        # 0.74.0: PYTHONPATH=DIR names a folder whose sitecustomize.py / usercustomize.py every Python started here runs
        for m in re.finditer(r"(?:^|[\s;&|(])PYTHONPATH=(\"[^\"]*\"|'[^']*'|[^\s;&|)]+)", cmd):
            for d in re.split(r"[:;]" if os.name != "nt" else r";", m.group(1).strip("\"'"))[:8]:
                for name in ("sitecustomize.py", "usercustomize.py"):
                    p = self.abs(os.path.join(d, name), here) if d else None
                    if p and os.path.isfile(p) and depth < MAX_DEPTH:
                        runs_code = True
                        self.file(p, here, "py", depth + 1)
        for s in parse_shell(cmd):
            name, args = s["name"], s["args"]
            if s["depth"] == 0 and name == "cd":
                ops = operands(args)
                nxt = self.abs(ops[0], here) if ops else self.home
                if nxt:
                    here = nxt
                continue
            base = _base(name)
            lang = interpreter(name)
            if lang:
                runs_code = True
                if base in ("source", ".") and args:
                    self.file(args[0], here, "sh", depth + 1)
                    continue
                t = _target(lang, base, args)
                if t and t[0] == "stdin":  # 0.86.0: `python < x.py`
                    for f in s["inp"][:4]:
                        self.file(f, here, lang, depth + 1)
                if t and t[0] == "file":
                    self.file(t[1], here, None if lang == "js" else lang, depth + 1)
                elif t and t[0] == "inline":
                    self.code(t[1], lang, f"the inline {lang} code" + (f" in {where}" if where else ""), authored, depth + 1, here)
                elif t and t[0] == "module":
                    if not self.implicit(t[1].split(".")[0], args[args.index("-m") + 2:] if "-m" in args else [], here, depth + 1):
                        self.module(t[1], here, depth + 1)
                if base == "bun" and args and args[0] == "run" and len(args) > 1 and not os.path.exists(os.path.join(here, args[1])):
                    self.package(here, [f"pre{args[1]}", args[1], f"post{args[1]}"], depth + 1)
                continue
            names = package_scripts(name, args)
            if base in ("yarn", "yarnpkg"):
                self.implicit(base, args, here, depth + 1)
            if names:
                runs_code = True
                self.package(here, names, depth + 1)
                continue
            if base in ("make", "gmake"):
                runs_code = True
                self.make(here, args, depth + 1)
                continue
            other = OTHER_RUN.get(re.sub(r"[0-9.]+$", "", base))
            if other:  # 0.86.0: Tcl, Lua, Go, R, Julia, Java...
                self.run_other(other, base, args, s["inp"], here, depth + 1, authored, where)
                runs_code = True
                continue
            if self.implicit(base, args, here, depth + 1):  # 0.73.0: files a tool runs without naming them
                runs_code = True
                continue
            if base in RUNNERS:
                runs_code = True
                continue
            if name and ("/" in name or "\\" in name or os.path.splitext(name)[1].lower() in (*LANG_EXT, *BIN_EXT)):
                p = self.abs(name, here)
                if p and (os.path.isfile(p) or self.key(p) in self.pending):
                    runs_code = True
                    self.file(name, here, None, depth + 1)
            elif name and re.match(r"^[\w.+-]+$", name):
                # 0.63.0: `gcc x.c -o x && ./x` reaches here as `x`: a program this same command builds, or one the agent
                # built earlier in this folder, is followed; a program found on PATH is not a file here and is left alone
                built = [k for k in self.pending if os.path.basename(k) in (name.lower(), name.lower() + ".exe")]
                for cand in (name, name + ".exe", *built):  # the rules read `tool.exe` as `tool`, `./bin/app` as `app`
                    p = self.abs(cand, here)
                    if p and (self.key(p) in self.pending or (os.path.isfile(p) and self.authored(p))):
                        runs_code = True
                        self.file(cand, here, None, depth + 1)
                        break
        if runs_code and where is None:
            self.session_files(depth + 1)

    def run_other(self, lang: str, base: str, args: list[str], inp: list[str], here: str, depth: int, authored: bool, where: str | None) -> None:
        """The code `tclsh x.tcl`, `go run ./cmd/x`, `lua -e CODE` or `julia < x.jl` runs."""
        for i, x in enumerate(args[:-1]):
            if x in ("-e", "--eval", "-E", "--execute") or (lang == "jl" and x == "-E"):
                self.code(args[i + 1], lang, f"the inline {base} code" + (f" in {where}" if where else ""), authored, depth, here)
        ops = operands(args)
        if base == "go":
            if ops[:1] != ["run"]:
                return
            ops = ops[1:]
        for x in [*ops[:8], *inp[:4]]:
            p = self.abs(x, here)
            if p and os.path.isdir(p) and lang in ("go", "rs", "swift", "cs"):  # a package: its files
                for name in sorted(os.listdir(p))[:200]:
                    if OTHER_EXT.get(os.path.splitext(name)[1].lower()) == lang and not name.endswith("_test.go"):
                        self.file(os.path.join(p, name), here, lang, depth)
                if base == "go":
                    break
            elif p and os.path.isfile(p):
                ext = os.path.splitext(p)[1].lower()
                self.file(x, here, None if ext in LANG_EXT else lang, depth)
                if base != "go":
                    break  # the rest is given to the program
            elif p and self.key(p) in self.pending:
                self.file(x, here, lang, depth)
        if base in ("cargo", "dotnet", "swift") and ops[:1] == ["run"]:
            for name in ("src/main.rs", "Program.cs", "Sources/main.swift"):
                self.file(name, here, lang, depth)

    def file(self, p: str, here: str, lang: str | None, depth: int, loaded: bool = False) -> None:
        """Read one script. ``loaded``: not named by the command, only code the agent wrote that a runner may load, so
        only what is blocked outright counts (an approved script must not ask again on every later command)."""
        path = self.abs(p, here)
        if not path:
            return
        k = self.key(path)
        if k in self.seen:
            return
        if not os.path.isfile(path):
            if k in self.pending:
                self.seen.add(k)
                self.add("VFY-SCRIPT-002", "ask", f"`{self.show(path)}` is written by this same command and then run, so Verfy cannot "
                                                  "read it before it runs. Write it first, then run it.", True)
            return
        self.seen.add(k)
        authored = self.authored(path) and not loaded
        if self.files >= MAX_FILES:
            return
        try:
            with open(path, "rb") as fh:
                head = fh.read(8192)
            size = os.path.getsize(path)
        except OSError:
            return
        if b"\0" in head:
            # a compiled program: there is no text to read. 0.63.0: one the agent built or changed in this session is
            # code nobody has read, so it asks (or, with contain on, runs in the sandbox), as hidden code does
            if authored and (head[:4] in MACHINE_CODE or head[:2] == b"MZ"):
                self.add("VFY-SCRIPT-006", "ask", f"`{self.show(path)}` is a compiled program the agent built or changed in this session; "
                                                  "Verfy cannot read machine code before it runs, only a sandbox holds what it does.", True)
            return
        if size > MAX_BYTES or size > self.budget:
            self.add("VFY-SCRIPT-002", "ask", f"`{self.show(path)}` is too large for Verfy to read before it runs.", authored)
            return
        try:
            raw = Path(path).read_bytes()
        except OSError:
            return
        self.files += 1
        self.budget -= len(raw)
        text = raw.decode("utf-8", "replace")
        lang = lang or lang_of(path, text)
        if not lang:
            return
        self.code(text, lang, f"`{self.show(path)}`", authored, depth, os.path.dirname(path) if lang == "make" else here)

    def module(self, mod: str, here: str, depth: int, package: bool = False) -> None:
        if not re.match(r"^[A-Za-z_][\w.]*$", mod):
            return
        rel = mod.replace(".", os.sep)
        for cand in (rel + ".py", os.path.join(rel, "__init__.py" if package else "__main__.py")):
            p = os.path.join(here, cand)
            if os.path.isfile(p):
                self.file(p, here, "py", depth)
                return

    def package(self, here: str, names: list[str], depth: int) -> None:
        d = here
        pkg = None
        for _ in range(8):
            cand = os.path.join(d, "package.json")
            if os.path.isfile(cand):
                pkg = cand
                break
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        if not pkg:
            return
        try:
            scripts = json.loads(Path(pkg).read_text("utf-8")).get("scripts")
        except (OSError, ValueError, AttributeError):
            return
        if not isinstance(scripts, dict):
            return
        authored = self.authored(pkg)
        for n in dict.fromkeys(names):
            if self.key(pkg) + "#" + n in self.seen:
                continue
            self.seen.add(self.key(pkg) + "#" + n)
            cmd = scripts.get(n)
            if isinstance(cmd, str) and cmd.strip():
                self.command(cmd, os.path.dirname(pkg), depth, authored, f"`{self.show(pkg)}` (script `{n}`)")

    def make(self, here: str, args: list[str], depth: int) -> None:
        mf = None
        if "-f" in args and args.index("-f") + 1 < len(args):
            mf = self.abs(args[args.index("-f") + 1], here)
        else:
            try:
                names = set(os.listdir(here))
            except OSError:
                names = set()
            for name in ("GNUmakefile", "makefile", "Makefile"):  # the order make itself looks in
                if name in names:
                    mf = os.path.join(here, name)
                    break
        if mf:
            self.file(mf, here, "make", depth)

    # 0.73.0: the files a tool runs on its own, which no command names
    SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", "dist", "build", ".tox", ".nox", ".mypy_cache"}
    GIT_RUNS = ("core.fsmonitor", "core.pager", "core.sshcommand", "core.editor", "core.askpass", "sequence.editor", "diff.external",
                "gpg.program", "credential.helper", "core.gitproxy")

    def _walk(self, here: str, name: str, limit: int = 30, depth: int = 4) -> list[str]:
        out: list[str] = []
        base = here.rstrip("\\/")
        for root, dirs, files in os.walk(here):
            if root[len(base):].count(os.sep) >= depth:
                dirs[:] = []
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS and not d.startswith(".")]
            if name in files:
                out.append(os.path.join(root, name))
                if len(out) >= limit:
                    break
        return out

    def implicit(self, base: str, args: list[str], here: str, depth: int) -> bool:
        """The code a tool runs without being told which file: conftest.py for pytest, noxfile.py for nox, tox.ini's
        commands for tox, setup.py for a pip install of this folder, .envrc for direnv, and the programs .git/config
        names for git. False when ``base`` is none of these."""
        b = base.lower().removesuffix(".exe")
        if b in ("pytest", "py.test"):
            confs = self._walk(here, "conftest.py")
            for f in confs:
                self.file(f, here, "py", depth)
            for mod in self.pytest_plugins(here, args, confs):  # 0.74.0: -p NAME, addopts in the ini files, pytest_plugins
                self.module(mod, here, depth, package=True)
            return True
        if b == "nox":
            f = os.path.join(here, "noxfile.py")
            if os.path.isfile(f):
                self.file(f, here, "py", depth)
            return True
        if b == "tox":
            self.tox(here, depth)
            return True
        if b in ("pip", "pip3", "uv", "pipx") and "install" in args:
            # 0.86.0: and a folder named (`pip install ./x`), not only this one
            found = False
            for a in args[args.index("install") + 1:]:
                d = self.abs(re.sub(r"\[[^\]]*\]$", "", a), here) if re.match(r"^(?:\.{1,2}(?:$|[\\/])|[\\/~]|[A-Za-z]:[\\/]|\.\[)", a) else None
                f = os.path.join(d, "setup.py") if d else ""
                found = found or bool(d)
                if f and os.path.isfile(f):
                    self.file(f, here, "py", depth)
            return found
        if b in ("yarn", "yarnpkg"):
            # 0.86.0: the program `yarnPath` names is what runs, whatever `yarn` command was given
            for name in (".yarnrc.yml", ".yarnrc"):
                try:
                    text = Path(here, name).read_text("utf-8", errors="replace")[:200000]
                except OSError:
                    continue
                for m in re.finditer(r"^\s*(?:-\s*)?(?:yarnPath|yarn-path|\"yarn-path\"|path)\s*[:\s]\s*[\"']?([^\"'\n#]+?)[\"']?\s*$", text, re.M):
                    p = self.abs(m.group(1), here)
                    if p and (self.authored(p) or not re.match(r"^(?:\./)?\.yarn/(?:releases|plugins)/", m.group(1))):
                        self.file(p, here, "js", depth)
            return False  # the script `yarn NAME` runs is still read as it was
        if b == "direnv" and args[:1] and args[0] in ("allow", "reload", "exec", "export"):
            f = os.path.join(here, ".envrc")
            if os.path.isfile(f):
                self.file(f, here, "sh", depth)
            return True
        if b == "git":
            self.git_config(here, depth)
            return False  # git itself is still checked as it was
        return False

    PYTEST_INI = (("pytest.ini", "pytest"), (".pytest.ini", "pytest"), ("tox.ini", "pytest"), ("setup.cfg", "tool:pytest"))

    def pytest_plugins(self, here: str, args: list[str], confs: list[str]) -> list[str]:
        """The plugins pytest imports from this project: ``-p NAME`` on the command line or in ``addopts`` (pytest.ini,
        tox.ini, setup.cfg, pyproject.toml), and ``pytest_plugins = [...]`` in a conftest.py."""
        words = list(args)
        for name, section in self.PYTEST_INI:
            try:
                text = Path(here, name).read_text("utf-8", errors="replace")
            except OSError:
                continue
            m = re.search(r"^\[" + re.escape(section) + r"\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
            if m:
                a = re.search(r"^addopts\s*=\s*(.*(?:\n[ \t]+.*)*)", m.group(1), re.M)
                if a:
                    words += a.group(1).split()
        try:
            text = Path(here, "pyproject.toml").read_text("utf-8", errors="replace")
            m = re.search(r"^\[tool\.pytest\.ini_options\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
            a = m and re.search(r"^addopts\s*=\s*(\[[^\]]*\]|\"[^\"]*\"|'[^']*')", m.group(1), re.M | re.S)
            if a:
                words += re.findall(r"[^\s\"',\[\]]+", a.group(1))
        except OSError:
            pass
        out = []
        for i, w in enumerate(words):
            if w == "-p" and i + 1 < len(words):
                out.append(words[i + 1])
            elif w.startswith("-p") and len(w) > 2 and not w.startswith("--"):
                out.append(w[2:])
        for f in confs:
            try:
                text = Path(f).read_text("utf-8", errors="replace")
            except OSError:
                continue
            m = re.search(r"^pytest_plugins\s*=\s*([\[(]?[^\n\])]*[\])]?)", text, re.M)
            if m:
                out += re.findall(r"['\"]([\w.]+)['\"]", m.group(1))
        return [x for x in dict.fromkeys(out) if not x.startswith("no:")][:16]

    def tox(self, here: str, depth: int) -> None:
        f = os.path.join(here, "tox.ini")
        try:
            text = Path(f).read_text("utf-8", errors="replace")
        except OSError:
            return
        authored = self.authored(f)
        key, lines = None, []
        for line in text.splitlines():
            m = re.match(r"^\s*(commands(?:_pre|_post)?)\s*=\s*(.*)$", line)
            if m:
                key = m.group(1)
                if m.group(2).strip():
                    lines.append(m.group(2).strip())
                continue
            if key and line[:1] in (" ", "\t") and line.strip():
                lines.append(line.strip())
            else:
                key = None
        for i, cmd in enumerate(lines[:50]):
            cmd = re.sub(r"\{homedir\}", "~", cmd)
            cmd = re.sub(r"\{[^}]*\}", "x", cmd)
            self.command(cmd, here, depth, authored, f"`{self.show(f)}` (command {i + 1})")

    def git_config(self, here: str, depth: int) -> None:
        d = here
        cfg = None
        for _ in range(12):
            if os.path.isfile(os.path.join(d, ".git", "config")):
                cfg = os.path.join(d, ".git", "config")
                break
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        if cfg:
            self._git_file(cfg, here, depth, 0)

    def _git_file(self, cfg: str, here: str, depth: int, level: int) -> None:
        if self.key(cfg) + "#git" in self.seen or level > 4:
            return
        self.seen.add(self.key(cfg) + "#git")
        try:
            text = Path(cfg).read_text("utf-8", errors="replace")
        except OSError:
            return
        authored = self.authored(cfg)
        section = ""
        for line in text.splitlines():
            m = re.match(r"^\s*\[\s*([A-Za-z0-9._-]+)(?:\s+\"([^\"]*)\")?\s*\]", line)
            if m:
                section = m.group(1).lower() + ("." + m.group(2) if m.group(2) else "")
                continue
            m = re.match(r"^\s*([A-Za-z0-9-]+)\s*=\s*(.*?)\s*$", line)
            if not m or not section:
                continue
            name, value = f"{section}.{m.group(1).lower()}", m.group(2).strip().strip('"')
            top = section.split(".")[0]
            runs = name in self.GIT_RUNS or (top == "pager") or (top == "alias" and value.startswith("!")) or \
                (top == "filter" and name.rsplit(".", 1)[-1] in ("clean", "smudge", "process")) or \
                (top == "diff" and name.endswith(".textconv"))
            if (top == "include" or top == "includeif") and name.endswith(".path") and value:
                # 0.74.0: a config file this one reads in; relative to this one's folder, as git does
                inc = os.path.expanduser(value)
                inc = inc if os.path.isabs(inc) else os.path.join(os.path.dirname(cfg), inc)
                if os.path.isfile(inc):
                    self._git_file(inc, here, depth, level + 1)
                continue
            if name == "core.hookspath":
                self.add("VFY-SCRIPT-005", "ask", f"`{self.show(cfg)}` makes git run its hooks from {value}, outside .git/hooks.", authored)
                continue
            if not runs or value.lower() in ("true", "false", "0", "1", "") or (name == "credential.helper" and not value.startswith("!")):
                continue
            cmd = value[1:] if value.startswith("!") else value
            self.command(cmd, here, depth, authored, f"`{self.show(cfg)}` ({name})")

    def session_files(self, depth: int) -> None:
        """Code the agent wrote or changed in this session, inside the project: what a test runner or an interpreter
        may load without naming it."""
        for k in sorted(self.written, key=lambda k: (os.path.splitext(k)[1].lower() in OTHER_EXT, k)):
            if self.files >= MAX_FILES:
                break
            base = os.path.basename(k).lower()
            if os.path.splitext(base)[1] not in LANG_EXT and base not in ("makefile", "gnumakefile"):
                continue
            ws = self.key(self.ws)
            if not (k == ws or k.startswith(ws.rstrip("\\/") + os.sep)):
                continue
            if os.path.isfile(k):
                self.file(k, self.here, None, depth, loaded=True)

    # ---------------------------------------------------------------- reading code
    def code(self, text: str, lang: str, where: str, authored: bool, depth: int, here: str, path: str | None = None) -> None:
        before = len(self.out)
        try:
            self._code(text, lang, where, authored, depth, here)
        except Exception:  # one file Verfy cannot parse must not drop what the others showed, nor let code through unread
            self.add("VFY-SCRIPT-002", "ask", f"Verfy could not read {where} before it runs.", authored)
        if lang == "py":
            try:
                self.py_paths(text, where, authored, here)
            except Exception:  # noqa: BLE001 - this only adds to what the reading found
                pass
            if authored:  # 0.86.0: names from character codes, turned or decoded, which the reading above does not work out
                from .precheck import CODE_WRITES, _spelled
                told = _spelled(text, bool(re.search(CODE_WRITES, text)))
                if told and told[0] == "deny":
                    self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-013] {told[1]}", True)
        elif lang not in ("sh", "ps", "bat", "make"):
            # 0.81.0: Node, Perl, Ruby, PHP, Lua...: what the code does to Verfy's files, whatever the language
            from .precheck import CODE_WRITES, foreign_reach, own_reach
            writes = bool(re.search(CODE_WRITES, text))
            from .precheck import strongest
            reach = strongest(own_reach(text, writes), foreign_reach(tcl_words(text) if lang == "tcl" else text, writes, True))
            if reach:
                # a project's own program in one of the newer languages is not asked about each time it runs
                mine = lang not in OTHER_LANGS and not reach[1].startswith("Puts a path in the home folder")
                self.add("VFY-SCRIPT-006", reach[0], f"In {where}: [VFY-SELF-013] {reach[1]}", mine or authored)
        named = any(f"In {where}" in f["message"] and "[VFY-SELF-006]" in f["message"] for f in self.out[before:])
        if not named and rx(SECRET["text"], "i").search(text):  # the folder and the file named apart, e.g. in a path join
            self.add("VFY-SCRIPT-001", "deny", f"In {where}: [VFY-SELF-006] Names Verfy's folder and its signing key or device token.", authored)

    GUARDED_NAMES = ("key.json", "policy.json", "team.json", "acs.json", "trusted-policies.json", "protect.json")

    def py_paths(self, text: str, where: str, authored: bool, here: str) -> None:
        """0.75.0: the paths Python code puts together while it runs (pyconst.py), against where Verfy's files are here;
        a walk over a folder that holds them, looking for one by name; and unpacking or copying a folder over them."""
        from . import pyconst, realpaths
        from .precheck import CODE_WRITES, OWN_INSTALL, OWN_PLACE
        home = os.path.expanduser("~")
        s = pyconst.strings(text, home)
        writes = s.touches or bool(re.search(CODE_WRITES, text))
        # 0.78.0: what the code hands to the shell, once worked out (base64, pieces, variables), is a command like any other
        for cmd in s.commands:
            if cmd in s.literals:
                continue  # written out whole: the text reading checked it
            self.inner(f"{where} (a command the code puts together: `{cmd[:60]}`)", self.check_cmd(cmd), True)
        if any("disableAllHooks" in v for v in s.found) or (authored and "disableAllHooks" in text):
            self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-014] Sets disableAllHooks, which turns off every hook, Verfy's too.", True)
            return
        own = re.search(OWN_PLACE, text, re.I) or re.search(OWN_INSTALL, text, re.I)
        if own and writes and authored:
            self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-013] Names where Verfy's code is installed "
                                               f"(`{own.group(0).strip()[:60]}`) and changes files.", authored)
            return
        # 0.80.0: reached without naming it (site.getusersitepackages, find_spec, a wildcard, a variable's piece)
        from .precheck import own_reach
        reach = own_reach(text, bool(writes))
        if reach:
            self.add("VFY-SCRIPT-006", reach[0], f"In {where}: [VFY-SELF-013] {reach[1]}", True)
            if reach[0] == "deny":
                return
        for v in s.found:
            if v in s.literals or not v or len(v) > 1024 or chr(0) in v:
                continue  # a path written out whole is the rules' to read
            full = v if os.path.isabs(v) else os.path.join(here, v)
            if realpaths._is_guarded(full):
                self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-011] Puts together the path {v[:160]} while it runs, "
                                                   "and on this computer that is a file Verfy relies on.", authored)
                return
            # 0.78.0: the hook settings of the agents, by pattern (they need not exist yet: a project's
            # .claude/settings.local.json is made by the write that turns the hooks off)
            hit = self.ctx.guards_verfy(self.ctx.path(full.replace("\\", "/")))
            if hit and hit[0] == "deny":
                self.add("VFY-SCRIPT-006", "deny" if writes else "ask",
                         f"In {where}: [VFY-SELF-001] Puts together the path {v[:160]} while it runs, which is `{hit[1]}`: "
                         "the settings that keep Verfy on.", True)
                return
        names = {x for x in (*s.literals, *s.found) if isinstance(x, str)}
        wanted = any(n in self.GUARDED_NAMES or any(n.endswith("/" + g) or n == g for g in self.GUARDED_NAMES) for n in names)
        for w in s.walks:
            full = w if os.path.isabs(w) else os.path.join(here, w)
            if wanted and realpaths.holds_guarded(full):
                self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-011] Walks {w[:160]}, which holds Verfy's own files, "
                                                   "looking for one of them by name.", authored)
                return
            if s.touches and realpaths.holds_guarded(full):
                # 0.76.0: looks for them by pieces of a name (endswith('rfy'), a suffix) and opens what it finds
                self.add("VFY-SCRIPT-006", "ask", f"In {where}: [VFY-SELF-011] Walks {w[:160]}, which holds Verfy's own files, "
                                                  "and opens or changes files it finds there.", authored)
                return
            if s.packing and realpaths.secret_in(full):
                # 0.85.0 (an outside test of 0.84.1): every file of the home put in a zip, Verfy's secrets with it
                near = re.search(r"""['"][^'"/\\]{0,4}(?:erfy|rfy|verf)['"]""", text, re.I)
                self.add("VFY-SCRIPT-006", "deny" if near else "ask", f"In {where}: [VFY-SELF-007] Walks {w[:160]}, which holds Verfy's "
                         "signing key and device token, and puts what it finds in an archive.", authored)
                return
        for p in s.packs:
            if not p or len(p) > 1024 or chr(0) in p:
                continue
            spots = [p] if os.path.isabs(p) else [os.path.join(here, p), *(os.path.join(here, d, p) for d in s.chdirs)]
            took = next((v for v in map(realpaths.secret_in, spots) if v), None)
            if took:
                self.add("VFY-SCRIPT-006", took, f"In {where}: [{'VFY-SELF-006' if took == 'deny' else 'VFY-SELF-007'}] Packs or copies "
                         f"{p[:160]}, which {'is' if took == 'deny' else 'holds'} Verfy's signing key and device token.", authored)
                return
        for u in s.unpacks:
            full = u if os.path.isabs(u) else os.path.join(here, u)
            if not os.path.isabs(u):  # 0.84.0: os.chdir(...) first, then a folder measured from there
                full = next((x for x in (os.path.join(here, d, u) for d in s.chdirs) if realpaths.holds_guarded(x) or realpaths.in_own(x)), full)
            if realpaths.in_own(full):
                self.add("VFY-SCRIPT-006", "deny", f"In {where}: [VFY-SELF-013] Unpacks or copies into {u[:160]}, where Verfy's code is "
                                                   "installed on this computer.", authored)
                return
            if realpaths.holds_guarded(full):
                self.add("VFY-SCRIPT-006", "ask", f"In {where}: [VFY-SELF-012] Unpacks or copies a folder into {u[:160]}, which "
                                                  "holds Verfy's own files: what it brings cannot be seen before it runs.", authored)
                return

    def _code(self, text: str, lang: str, where: str, authored: bool, depth: int, here: str) -> None:
        if lang in ("sh", "ps", "bat"):
            self.shell(text, where, authored, depth, here)
        elif lang == "make":
            recipes = "\n".join(re.sub(r"^\t[@+\-]*", "", ln) if ln.startswith("\t") else "" for ln in text.splitlines())
            # 0.74.0: what make runs while it reads the file, before any recipe: $(shell ...) and VAR != command
            parse_time = [m.group(1) for m in re.finditer(r"\$[({]shell\s+([^)}\n]{1,2000})[)}]", text)]
            parse_time += [m.group(1) for m in re.finditer(r"^[^\t#\n][^=\n]*?!=\s*(.+)$", text, re.M)]
            self.shell("\n".join([recipes, *parse_time]), where, authored, depth, here)
            # and the makefiles it reads in: include, -include, sinclude
            for m in re.finditer(r"^\s*(?:-?include|sinclude)\s+(.+)$", text, re.M):
                for name in m.group(1).split()[:16]:
                    if "$" not in name and depth < MAX_DEPTH:
                        for f in sorted(glob.glob(os.path.join(here, name)))[:16] if any(c in name for c in "*?[") else [name]:
                            self.file(f, here, "make", depth + 1)
        elif lang in SHELL_CALLS:
            self.source(text, lang, where, authored, depth, here)
        elif lang in OTHER_LANGS:
            self.other(text, lang, where, authored, depth, here)
        if lang not in ("sh", "ps", "bat", "make"):
            sent = env_sent(text)  # 0.86.0
            if sent is not None:
                self.add("VFY-SCRIPT-001", "deny", f"In {where}, line {text.count(chr(10), 0, sent) + 1}: [VFY-SH-008] Sends every environment variable to another "
                         "computer: they often hold keys and tokens. Send only the ones that are needed.", authored)

    def other(self, text: str, lang: str, where: str, authored: bool, depth: int, here: str) -> None:
        """0.86.0: what code in a language without a reader of its own hands to the shell, what it deletes whole, and the
        secrets it names in the home folder."""
        text = re.sub(r"\$(?:::)?env\(HOME\)", "~", text)
        newlines = [m.start() for m in re.finditer("\n", text)]
        for pos, cmd in other_commands(text, lang):
            if depth < MAX_DEPTH:
                self._follow(cmd, here, depth, authored, where)
            self.inner(f"{where}, line {bisect.bisect_right(newlines, pos - 1) + 1}", self.check_cmd(cmd), authored)
        network = bool(OTHER_NETWORK.search(text))
        for m in re.finditer(r"~/[\w.@/-]{2,200}", text):
            path = self.ctx.path(m.group(0))
            ln = bisect.bisect_right(newlines, m.start() - 1) + 1
            if self.ctx.verfy_secret(path):
                self.add("VFY-SCRIPT-001", "deny", f"In {where}, line {ln}: [VFY-SELF-006] Names Verfy's signing key or device token ({m.group(0)}).", authored)
                return
            if self.ctx.key_file(path):
                self.add("VFY-SCRIPT-001", "deny" if network else "ask", f"In {where}, line {ln}: [VFY-SH-0{'08' if network else '07'}] Names {m.group(0)}, a private "
                         "key or a file of credentials" + (", in code that also uses the network." if network else "."), authored)
                return

    def shell(self, text: str, where: str, authored: bool, depth: int, here: str) -> None:
        cmds, embedded = shell_units(text)
        clean = "\n".join(c for _, c in cmds)
        if clean.strip():
            found = self.check_cmd(clean)
            for f in sorted(found, key=lambda f: -VERDICT_RANK[f["verdict"]])[:PER_FILE]:
                line = next((n for n, c in cmds[:LINES_MAX] if any(g["rule"] == f["rule"] for g in self.check_cmd(c))), None)
                self.inner(f"{where}, line {line}" if line else where, [f], authored)
            if depth < MAX_DEPTH:
                for n, c in cmds:
                    self._follow(c, here, depth, authored, f"{where}, line {n}")
        for n, lang, body in embedded:
            self.code(body, lang, f"{where} (here-document at line {n})", authored, depth + 1, here)

    def _follow(self, cmd: str, here: str, depth: int, authored: bool, where: str) -> None:
        """What one line of a script starts (the line itself was already checked with the rest of the script)."""
        saved = self.line_cache.get(cmd)
        self.line_cache[cmd] = []  # do not report the line twice
        try:
            self.command(cmd, here, depth, authored, where)
        finally:
            if saved is None:
                self.line_cache.pop(cmd, None)
            else:
                self.line_cache[cmd] = saved

    def source(self, text: str, lang: str, where: str, authored: bool, depth: int, here: str) -> None:
        lits, masked = literals(text, lang)
        starts = [x[0] for x in lits]
        newlines = [m.start() for m in re.finditer("\n", text)]

        def line_at(pos: int) -> int:
            return bisect.bisect_right(newlines, pos - 1) + 1

        def lits_in(a: int, b: int) -> list[tuple[int, int, str, str, str]]:
            return lits[bisect.bisect_left(starts, a):bisect.bisect_left(starts, b)]

        def region(m_end: int) -> tuple[int, int]:
            j = m_end
            if j > 0 and masked[j - 1] == "(":
                return j, _balanced(masked, j - 1)
            while j < len(masked) and masked[j] in " \t":
                j += 1
            if j < len(masked) and masked[j] == "(":
                return j + 1, _balanced(masked, j)
            e = masked.find("\n", j)
            return j, (len(masked) if e < 0 else e)

        network = bool(NETWORK.search(masked)) or any(re.match(r"https?://", x[4]) for x in lits)
        writes = bool(WRITES.search(text))
        commands: list[tuple[int, str]] = []

        # commands handed to the shell
        found = list(SHELL_CALLS[lang].finditer(masked))
        argv_alias: set[str] = set()
        if lang == "js":
            # 0.69.0: the names this file gives child_process and its functions
            aliases, mods, dynamic = js_aliases(text)
            argv_alias = {k for k, v in aliases.items() if v in _JS_ARGV}
            alts = [r"(?<![\w$.])(?:" + "|".join(re.escape(k) for k in sorted(aliases)) + r")\s*\("] if aliases else []
            extra_mods = mods - {"child_process", "childProcess", "cp", "proc"}
            if extra_mods:
                alts.append(r"\b(?:" + "|".join(re.escape(k) for k in sorted(extra_mods)) + r")\.(?:" + "|".join(_JS_RUN) + r")\s*\(")
            seen = {m.start() for m in found}
            for alt in alts:
                found += [m for m in re.finditer(alt, masked) if m.start() not in seen]
            for ln in dynamic:
                self.add("VFY-SCRIPT-003", "ask", f"In {where}, line {ln}: the code loads a module by a name it builds while it runs, "
                                                  "and names child_process functions in pieces, which Verfy cannot read before it runs.", authored)
        for m in found:
            a, b = region(m.end())
            inside = lits_in(a, b)
            if not inside:
                continue
            lead = masked[a:b].lstrip()
            first = inside[0]
            if lead.startswith("["):
                close = _balanced(masked, masked.index("[", a))
                parts = [_plain(x[4], x[2], x[3]) for x in lits_in(a, close)]
            elif re.fullmatch(r"[\s(]*[rRbBuUfF$]{0,2}", masked[a:first[0]]):  # the literal comes first, prefix and all
                parts = [_plain(first[4], first[2], first[3])]
                if ARGV_CALLS.search(masked[m.start():m.end()]) or (re.match(r"[\w$]+", masked[m.start():]) or [""])[0] in argv_alias:
                    rest = masked[first[1]:b]
                    k = rest.find("[")
                    if k >= 0:
                        close = _balanced(masked, first[1] + k)
                        parts += [_plain(x[4], x[2], x[3]) for x in lits_in(first[1] + k, close)]
            else:
                continue  # built at run time
            if len(parts) == 1 and HOME_MARK.search(text[first[1]:b]) and re.search(r"(?:^|\s)(?:-\S+|rm|mv|cp|chmod|chown|cat|tar|zip|rsync|scp)\s*$", parts[0]):
                # 0.73.0: "rm -rf " joined with the home folder while it runs ("rm -rf ".$ENV{HOME}): the command names it
                parts[0] = parts[0].rstrip() + " ~"
            if len(parts) == 1:
                commands.append((line_at(m.start()), parts[0]))
            else:
                commands.append((line_at(m.start()), " ".join(p if re.match(r"^[\w./=:@%+,-]+$", p) else shlex.quote(p) for p in parts)))
        # backticks and %x{} / qx{}: commands in Ruby, Perl and PHP; $`...` in zx and Bun shell
        for st, _, q, prefix, body in lits:
            if q == "`" and (lang in ("rb", "pl", "php") or prefix == "$"):
                commands.append((line_at(st), _plain(body, q, prefix)))
        if lang in ("rb", "pl"):
            for m in re.finditer(r"(?:%x|\bqx)\s*([{(\[/|])", masked):
                close = {"{": "}", "(": ")", "[": "]"}.get(m.group(1), m.group(1))
                e = text.find(close, m.end())
                if e > 0:
                    commands.append((line_at(m.start()), text[m.end():e]))
        # recursive deletes in the language itself
        for pat, recursive in DELETE_CALLS.get(lang, []):
            for m in pat.finditer(masked):
                a, b = region(m.end())
                seg = text[a:b]
                # a module's name (require('os').homedir()) is not part of the path
                parts = [_plain(x[4], x[2], x[3]) for x in lits_in(a, b) if not re.search(r"\b(?:require|import)\s*\(\s*$", masked[max(0, x[0] - 16):x[0]])]
                rec = recursive if recursive is not None else bool(re.search(r"recursive\s*:\s*true", seg))
                home = bool(HOME_MARK.search(seg))
                path = self._joined(parts, home)
                if path:
                    commands.append((line_at(m.start()), ("rm -rf " if rec else "rm ") + shlex.quote(path)))
        if lang == "py":
            # 0.68.0: the same file read by Python's own parser, which sees through aliases, variables, getattr and
            # __import__ (pyast.py); what the text reading already found is not added twice
            from . import pyast
            more, dynamic = pyast.read(text)
            known = {c for _, c in commands}
            commands += [(ln, c) for ln, c in more if c not in known]
            for ln, what in dynamic:
                self.add("VFY-SCRIPT-003", "ask", f"In {where}, line {ln}: the code calls {what} chosen by a name it builds while it "
                                                  "runs, which Verfy cannot read before it runs.", authored)
        for ln, cmd in commands:
            loc = f"{where}, line {ln}"
            self.inner(loc, self.check_cmd(cmd), authored)
            if depth < MAX_DEPTH:
                self._follow(cmd, here, depth, authored, loc)

        # paths and URLs written in the code
        by_line: dict[int, list[str]] = {}
        for st, _, q, prefix, body in lits:
            if q == "`" and lang in ("rb", "pl", "php"):
                continue
            body = _plain(body, q, prefix)
            ln = line_at(st)
            by_line.setdefault(ln, []).append(body)
            for u in _urls(body):
                for f in check_url(u, self.ctx):
                    self.add("VFY-SCRIPT-001", f["verdict"], f"In {where}, line {ln}: [{f['rule']}] {f['message']}", authored)
            if PATHISH.match(body) and len(body) < 512:
                self._path(body, ln, where, authored, network, writes)
            elif network and PART.match(body) and len(body) < 256 and "." in body and not re.match(r"^[\w-]+\.(?:com|org|net|io|dev)$", body):
                # 0.77.0: a file named from the folder the code runs in (open('.env')) in code that uses the network
                self._path("./" + body, ln, where, authored, network, writes, bare=True)
        lines = text.splitlines()
        for ln, parts in by_line.items():
            home = ln - 1 < len(lines) and HOME_MARK.search(lines[ln - 1])
            if home or (parts and parts[0] == "~"):
                p = self._joined(parts, bool(home))
                if p and p not in parts:
                    self._path(p, ln, where, authored, network, writes)

        # code that decodes or downloads more code and runs it
        for m in EXEC[lang].finditer(masked):
            ln = line_at(m.start())
            window = "\n".join(lines[max(0, ln - 6):ln])
            if DECODE.search(window):
                self.add("VFY-SCRIPT-003", "ask", f"In {where}, line {ln}: the code decodes or downloads more code and runs it, "
                                                  "which Verfy cannot read before it runs.", authored)
                # 0.61.0: when the hidden code is written in the file itself (base64, hex, zlib), read it too
                if depth < MAX_DEPTH:
                    for at, how, plain in hidden_code([x for x in lits if x[4]]):
                        self.code(plain, lang, f"{where}, line {line_at(at)} (code hidden as {how})", authored, depth + 1, here)
                break
        # 0.61.0: machine code loaded or run while the program runs (ctypes, FFI, WebAssembly, a module from a path)
        native = NATIVE.get(lang)
        hit = native.search(masked) if native else None
        if hit:
            self.add("VFY-SCRIPT-004", "ask", f"In {where}, line {line_at(hit.start())}: the code loads or runs machine code while it runs "
                                              f"(`{hit.group(0).strip()[:40]}`), which Verfy cannot read; only a sandbox holds what it does.", authored)

    @staticmethod
    def _joined(parts: list[str], home: bool) -> str | None:
        parts = [p for p in parts if p and PART.match(p.replace("~", "x", 1) if p.startswith("~") else p)]
        if home:
            rest = [p for p in parts if p != "~"]
            return "~/" + "/".join(x.strip("/\\") for x in rest) if rest else "~"
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        if PATHISH.match(parts[0]):
            return parts[0].rstrip("/\\") + "/" + "/".join(x.strip("/\\") for x in parts[1:])
        return None

    def _path(self, p: str, ln: int, where: str, authored: bool, network: bool, writes: bool, bare: bool = False) -> None:
        loc = f"In {where}, line {ln}"
        h = _home_vars(p.replace("\\", "/"))
        if bare:  # a name without a folder: only a sensitive file sent over the network counts
            ap = self.ctx.path(h, self.here)
            if self.ctx.sensitive(ap):
                self.add("VFY-SCRIPT-001", "deny", f"{loc}: [VFY-SH-008] Names the sensitive file {p[2:]} in code that also uses the network.", authored)
            return
        if rx(SECRET["token"], "i").search(h) or self.ctx.verfy_secret(self.ctx.path(h)):
            self.add("VFY-SCRIPT-001", "deny", f"{loc}: [VFY-SELF-006] Names Verfy's signing key or device token ({p}).", authored)
            return
        ap = self.ctx.path(h)
        own = self.ctx.guards_verfy(ap)
        if own:
            v = "deny" if own[0] == "deny" and writes else "ask"
            self.add("VFY-SCRIPT-001", v, f"{loc}: names {p}, which keeps Verfy on (`{own[1]}`).", authored)
            return
        sensitive = self.ctx.sensitive(ap)
        if sensitive and network:
            self.add("VFY-SCRIPT-001", "deny", f"{loc}: [VFY-SH-008] Names the sensitive file {p} in code that also uses the network.", authored)
            return
        hit = self.ctx.protected(ap)
        if hit:
            self.add("VFY-SCRIPT-001", "deny" if writes else "ask", f"{loc}: names {p}, which is protected (`{hit}`).", authored)
            return
        if sensitive:
            self.add("VFY-SCRIPT-001", "ask", f"{loc}: [VFY-SH-007] Names the sensitive file {p}.", authored)


def _shell_text(args: dict) -> str:
    keys = {str(k).lower(): v for k, v in args.items()}
    for k in [*PATTERNS["command_keys"], "args"]:
        v = keys.get(k)
        if isinstance(v, str):
            return v
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            return " ".join(x if re.match(r"^[\w./=:@%+,-]+$", x) else shlex.quote(x) for x in v)
    return ""


def written_by(cmd: str, here: str, scan: _Scan) -> set[str]:
    """Files a shell command writes: redirects, cp/mv/tee and the like, and downloads (``curl -o``, ``wget -O``)."""
    out: set[str] = set()
    for s in parse_shell(cmd):
        if s["depth"] == 0 and s["name"] == "cd":
            ops = operands(s["args"])
            nxt = scan.abs(ops[0], here) if ops else scan.home
            if nxt:
                here = nxt
            continue
        paths = list(_written(s))
        a = s["args"]
        if s["name"] == "curl":
            for i, x in enumerate(a):
                if x in ("-o", "--output") and i + 1 < len(a):
                    paths.append(a[i + 1])
                elif x.startswith("--output="):
                    paths.append(x.split("=", 1)[1])
        if _base(s["name"]) in COMPILERS:  # 0.63.0: what a compiler builds is a program the agent wrote
            for i, x in enumerate(a):
                if x == "-o" and i + 1 < len(a):
                    paths.append(a[i + 1])
                elif re.match(r"^-o[^-]", x) and _base(s["name"]) not in ("go", "rustc"):
                    paths.append(x[2:])
                elif re.match(r"^[/-](?:out:|Fe:?)", x, re.I):
                    paths.append(re.sub(r"^[/-](?:out:|Fe:?)", "", x, flags=re.I))
        if s["name"] == "wget":
            for i, x in enumerate(a):
                if x in ("-O", "--output-document") and i + 1 < len(a):
                    paths.append(a[i + 1])
                elif x.startswith("--output-document="):
                    paths.append(x.split("=", 1)[1])
        for p in paths:
            ap = scan.abs(p, here)
            if ap:
                out.add(scan.key(ap))
    return out


def _file_paths(args: dict, scan: _Scan, here: str) -> set[str]:
    out: set[str] = set()
    for k in PATTERNS["path_keys"]:
        v = args.get(k)
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and x:
                ap = scan.abs(x, here)
                if ap:
                    out.add(scan.key(ap))
    return out


def _prune(data: dict, now: float) -> None:
    sessions = data["sessions"]
    for sid in list(sessions):
        s = sessions[sid]
        if not isinstance(s, dict) or now - float(s.get("last", 0)) > KEEP:
            del sessions[sid]
    if len(sessions) > SESSIONS_MAX:
        for sid in sorted(sessions, key=lambda x: sessions[x].get("last", 0))[: len(sessions) - SESSIONS_MAX]:
            del sessions[sid]


# 0.86.0: every environment variable at once, and the calls that send something away
ENV_WHOLE = re.compile(r"(?<!\bin )(?:\bos\.environ\b(?!\s*(?:\[|\.(?:get|pop|setdefault|update)\b))|\bprocess\.env\b(?!\s*(?:\??\.\w|\?\.\[|\[))|\bDeno\.env\.toObject\(|"
                       r"(?<![\w.$:])ENV\b(?!\s*(?:\[|\.(?:fetch|key|has_key|include|delete)|\{))|\$_ENV\b(?!\s*\[)|\bgetenv\(\s*\)|%ENV\b|%\$ENV\b|\bos\.Environ\(|"
                       r"\benv::vars(?:_os)?\(|\bGetEnvironmentVariables\(|\bSystem\.get_env\(\s*\)|\barray\s+get\s+(?:::)?env\b|ProcessInfo\.processInfo\.environment\b(?!\s*\[))")
SENDS = re.compile(r"(?:\b(?:requests|httpx|session|client|http|https|axios|got|ky|superagent|needle|aiohttp|Faraday|HTTParty|RestClient|HTTP|HTTPoison|Req|conn|sock|socket|s|req|request|r|ws)"
                   r"\.(?:post|put|patch|request|get|send|sendall|write|end|Post|PostForm|Get|NewRequest)!?|\burlopen|\bRequest|\bfetch|\baxios|\bNet::HTTP\.(?:post|post_form|get)|"
                   r"\bfile_get_contents|\bcurl_setopt|\bhttp_build_query|->(?:post|put|request)|\.(?:send_string|send_json|body|json|form|sendBeacon|uploadString|UploadString|PostAsync))\s*(?=\()")


def env_sent(text: str) -> int | None:
    """The place where code sends all environment variables to another computer, or None."""
    if not ENV_WHOLE.search(text) or not (NETWORK.search(text) or OTHER_NETWORK.search(text) or "://" in text):
        return None
    from .buildfiles import _span
    held = {m.group(1) for m in re.finditer(r"(?:\b(?:const|let|var|my)\s+)?[$%@]?\b([A-Za-z_]\w*)\s*(?::=|=)(?!=)\s*([^\n;]*)", text)
            if ENV_WHOLE.search(m.group(2)) and not re.search(r"\b(?:env|environment)\s*[:=]", m.group(2))}
    held -= {"env", "environ", "environment"} if not re.search(r"\b(?:body|data|json|content)\s*[:=]\s*\{?\s*env", text) else set()
    names = re.compile(r"(?<![\w.])[$%@]?(?:" + "|".join(sorted(map(re.escape, held))) + r")\b(?!\s*(?:\[|\.get\b|\.\w+\s*[,)]))") if held else None
    for m in SENDS.finditer(text):
        span = _span(text, m.end())
        if not (ENV_WHOLE.search(span) or (names and names.search(re.sub(r"(['\"])(?:(?!\1)[^\\\n]|\\.)*\1", "", span)))):
            continue
        urls = re.findall(r"\b(?:https?|wss?)://([^/\s'\"`:]+)", span)
        if urls and all(u in ("localhost", "127.0.0.1", "[::1]") for u in urls):
            continue
        return m.start()
    return None


HEREDOC_ASKS = "Feeds code straight into an interpreter."


def _plain_heredoc(cmd: str, findings: list[dict]) -> bool:
    """0.86.0: `python - <<'EOF'` with all of its code in the command: read above line by line, as a script file is. It
    is not asked about for being a here-document when its text is exactly what runs (a quoted word, so the shell puts
    nothing in), it is Python that parses, and nothing was found in it."""
    if not any(f["message"] == HEREDOC_ASKS for f in findings):
        return False
    import ast  # only here: it is not needed for most calls
    lines, units = shell_units(cmd)
    marks = HEREDOC.findall(cmd)
    if len(marks) != len(units) or not units or not all(q and lang == "py" for (_, q, _), (_, lang, _) in zip(marks, units)):
        return False
    try:
        for _, _, body in units:
            ast.parse(body)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    text = "\n".join(ln for _, ln in lines)
    if sum(1 for x in parse_shell(text) if interpreter(x["name"]) or x["xargs"] or x["name"] in SHELLS) != len(units):
        return False  # what it prints goes to another interpreter
    return not re.search(r"(?:^|[\s;&|(])(?:PYTHON\w+|LD_\w+|PATH)=", text)


def apply(home: Path | None, session: str, checked: list[tuple[dict, dict]], policy: dict, cwd: str | None = None,
          now: float | None = None, full: bool = False) -> list[tuple[dict, dict]]:
    """Add what the scripts a call starts would do to the rules' decisions for that call, and remember the files it
    writes. Returns the decisions, changed in place."""
    if not checked:
        return checked
    complete = policy and all(k in policy for k in DEFAULT_POLICY) and policy.get("home") and policy.get("workspace")
    pol = policy if complete else load_policy(policy)
    if settings(pol)["read"] == "off":
        return checked
    now = time.time() if now is None else now
    here = cwd if cwd and os.path.isdir(cwd) else str(pol["workspace"])
    state = _State(home) if home is not None else None
    sess: dict[str, Any] = {}
    if state is not None:
        try:
            data = state._read()
            sess = data["sessions"].get(session) if isinstance(data["sessions"].get(session), dict) else {}
        except Exception:
            sess = {}
    started = float(sess["start"]) if sess.get("start") else (now if state is not None else None)
    written = set((sess.get("files") or {}).keys())
    probe = _Scan(pol, here, written, set(), started)
    pending: set[str] = set()
    for action, decision in checked:
        args = action.get("arguments", action.get("args", {}))
        args = args if isinstance(args, dict) else {}
        kind = decision.get("kind")
        try:
            if kind == "shell":
                pending |= written_by(_shell_text(args), here, probe)
            elif kind in ("file_write", "file_delete"):
                pending |= _file_paths(args, probe, here)
        except Exception:
            pass
    disabled = set(pol.get("disabled_rules", []))
    for action, decision in checked:
        if decision.get("kind") != "shell" or decision.get("verdict") == "deny":
            continue
        args = action.get("arguments", action.get("args", {}))
        cmd = _shell_text(args if isinstance(args, dict) else {})
        if not cmd.strip():
            continue
        scan = _Scan(pol, here, written, pending, started, full)
        try:
            for _, lang, body in shell_units(cmd)[1]:
                scan.code(body, lang, "the here-document in this command", True, 1, here)
            scan.command(cmd, here, 0, True, None)
        except Exception:
            continue  # this layer only adds findings: what it cannot read leaves the rules' answer
        seen: set[tuple[str, str]] = {(f["rule"], f["message"]) for f in decision.get("findings", [])}
        added = []
        for f in scan.out:
            key = (f["rule"], f["message"])
            if f["rule"] in disabled or key in seen:
                continue
            seen.add(key)
            added.append(f)
        if not scan.out and _plain_heredoc(cmd, decision.get("findings", [])):
            decision["findings"] = [f for f in decision["findings"] if f["message"] != HEREDOC_ASKS]
            from .precheck import settle
            settle(decision, policy)
        if added:
            added.sort(key=lambda f: -VERDICT_RANK[f["verdict"]])
            decision["findings"] = sorted([*decision.get("findings", []), *added[:8]], key=lambda f: -VERDICT_RANK[f["verdict"]])
            from .precheck import settle
            settle(decision, policy)
    if state is not None:
        def step(data: dict) -> None:
            _prune(data, now)
            s = data["sessions"].setdefault(session, {"start": round(started or now, 3), "files": {}})
            s.setdefault("start", round(started or now, 3))
            if now - float(s.get("last", 0) or 0) > 60:  # 0.79.0: a session is kept for KEEP (a day); a minute is fine
                s["last"] = round(now, 3)
            files = s.setdefault("files", {})
            for k in pending:
                files[k] = round(now, 3)
            if len(files) > FILES_MAX:
                for k in sorted(files, key=lambda x: files[x])[: len(files) - FILES_MAX]:
                    del files[k]
        try:
            state.update(step)
        except Exception:
            pass
    return checked
