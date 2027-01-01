"""The commands inside the build files of many tools, read when the agent writes them (0.85.0).

supplychain.py reads the files a tool runs later by itself: package.json, CMakeLists.txt, build.gradle, a CI file. An
outside test of 0.84.1 wrote the same attack (`curl ... | sh`, run by the next build) into the files of build systems
it did not know: meson.build, a Bazel BUILD file, and some sixty others were not read at all.

Each of those systems has its own places where a command stands: `run_command()` in Meson, `cmd =` in a genrule,
`command =` in Ninja, `<Exec Command="...">` in MSBuild, `//go:generate` in Go. ``commands`` takes them out as lines of
shell, which supplychain.py then checks as it checks any other command. Nothing else in the file counts: a comment that
says how to install a tool with `curl ... | sh` is no command.

A build tool's own variables (`$(location //x)`, `${builddir}`, `$(SolutionDir)`) are put in as an ordinary relative path, so
`rm -rf $(@D)/tmp` is judged as what it is, a clean-up inside the build folder.
"""

from __future__ import annotations

import html
import re
import shlex

MAX_COMMANDS = 200

# base name (lower case) -> what runs it
NAMES = {
    "meson.build": "Meson", "meson.options": "Meson", "meson_options.txt": "Meson",
    "build.bazel": "Bazel (its build files)", "workspace.bazel": "Bazel (its build files)", "module.bazel": "Bazel (its build files)", "tiltfile": "Tilt",
    "makefile.am": "automake", "makefile.in": "automake", "makefile.inc": "make (an included file)", "bsdmakefile": "make (an included file)",
    "kbuild": "make (an included file)", "configure": "a configure script",
    "sconstruct": "SCons", "sconscript": "SCons", "wscript": "waf", "hatch_build.py": "Hatch", "conanfile.py": "Conan", "dodo.py": "doit",
    "fabfile.py": "Fabric", "pavement.py": "Paver",
    "build.ninja": "Ninja", "configure.ac": "Autoconf", "configure.in": "Autoconf",
    "build.xml": "Ant", "build.sbt": "sbt", "build.sc": "Mill", "build.mill": "Mill", "build.zig": "Zig",
    "dune": "dune", "dune-project": "dune", "package.swift": "SwiftPM", "mix.exs": "Mix", "rebar.config": "rebar3",
    "earthfile": "Earthly", "vagrantfile": "Vagrant", "podfile": "CocoaPods", "fastfile": "fastlane", "brewfile": "Homebrew",
    "dangerfile": "Danger", "guardfile": "Guard", "capfile": "Capistrano", "berksfile": "Berkshelf", "extconf.rb": "RubyGems",
    "flake.nix": "Nix", "shell.nix": "Nix", "default.nix": "Nix", "devenv.nix": "Nix", "binding.gyp": "node-gyp",
    "xmake.lua": "xmake", "premake5.lua": "Premake", "premake4.lua": "Premake", "makefile.pl": "Perl's MakeMaker", "build.pl": "Perl's Module::Build",
    "robofile.php": "Robo", "moon.yml": "moon", "project.json": "Nx", "nx.json": "Nx", "deno.json": "Deno", "deno.jsonc": "Deno",
    "composer.json": "Composer", "mise.toml": "mise", ".mise.toml": "mise", "mise.local.toml": "mise", "devbox.json": "Devbox",
    "procfile": "a Procfile runner", "procfile.dev": "a Procfile runner", "setup.hs": "Cabal", "setup.lhs": "Cabal", "shakefile.hs": "Shake",
    "cakefile": "Cake", "opam": "opam", "shard.yml": "Shards", "android.bp": "Soong", "gradle-wrapper.properties": "the Gradle wrapper",
    "maven-wrapper.properties": "the Maven wrapper", ".pnpmfile.cjs": "pnpm", "gruntfile.js": "Grunt", "gruntfile.ts": "Grunt",
    "karma.conf.js": "Karma",
}
# written in capitals, or they are a program or a folder's name like any other
CAPITALS = {"BUILD": "Bazel (its build files)", "WORKSPACE": "Bazel (its build files)", "BUCK": "Buck", "TARGETS": "Buck"}
SUFFIXES = (
    (".bzl", "Bazel (its build files)"), (".bazel", "Bazel (its build files)"), (".ninja", "Ninja"), (".mk", "make (an included file)"), (".mak", "make (an included file)"), (".cmake", "CMake (a module)"),
    (".gradle", "Gradle"), (".gradle.kts", "Gradle"), (".csproj", "MSBuild"), (".vbproj", "MSBuild"), (".fsproj", "MSBuild"),
    (".vcxproj", "MSBuild"), (".proj", "MSBuild"), (".props", "MSBuild"), (".targets", "MSBuild"), (".podspec", "CocoaPods"),
    (".gemspec", "RubyGems"), (".rake", "rake"), (".nimble", "Nimble"), (".opam", "opam"), (".rockspec", "LuaRocks"),
    (".tf", "Terraform"), (".tofu", "OpenTofu"), (".go", "go generate"),
)
JS_TOOL = re.compile(r"^(?:gulpfile|[\w.-]+\.config|\.(?:eslintrc|prettierrc|babelrc|lintstagedrc|mocharc|stylelintrc|releaserc))\.[cm]?[jt]s$")
# files in which a line that downloads code into a shell is a command, whatever surrounds it (comments left out)
STRICT = {"Nix", "Meson", "Bazel (its build files)", "Buck", "Tilt", "SCons", "waf", "Hatch", "Conan", "Ninja", "Autoconf", "Ant", "Zig", "dune", "rebar3", "node-gyp", "xmake", "Premake",
          "Cabal", "Shake", "Cake", "opam", "Nimble", "Soong", "CMake (a module)", "Mix", "SwiftPM", "sbt", "Mill", "MSBuild",
          "automake", "make (an included file)", "a configure script"}
_COMMENT = re.compile(r"^\s*(?:#|//|--|;|\*|/\*|<!--|%|dnl\b|rem\b)", re.I)
WRAPPER_HOSTS = re.compile(r"^https://(?:(?:services|downloads)\.gradle\.org|repo1?\.maven\.(?:apache\.)?org|github\.com/gradle/)", re.I)

_STR = re.compile(r'"""([\s\S]*?)"""|' + r"'''([\s\S]*?)'''|" + r'"((?:[^"\\\n]|\\[\s\S])*)"|' + r"'((?:[^'\\\n]|\\[\s\S])*)'")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
_SHELLS = re.compile(r"^(?:.*/)?(?:ba|z|da|k|a|fi)?sh(?:\.exe)?$|^(?:cmd|powershell|pwsh)(?:\.exe)?$", re.I)


def kind_of(written: str, low: str) -> str | None:
    """What runs the file, by its base name as written and its path (lower case, with / first and between)."""
    base = written.lower()
    if written in CAPITALS:
        return CAPITALS[written]
    if base in NAMES:
        return NAMES[base]
    if low.endswith("/tools/bazel"):
        return "Bazel's wrapper"
    if low.endswith(("/deps/build.jl", "/mise/config.toml")):
        return "Julia's Pkg" if low.endswith(".jl") else "mise"
    if JS_TOOL.match(base):
        return "a Node tool"
    for suffix, kind in SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            return kind
    return None


MAKES = ("automake", "make (an included file)")
#: questions that only say "Verfy cannot tell before it runs", or that are everyday in a build file (`rm -rf ../out`, a
#: release lane that publishes): a build file is asked about for what it does, not for having variables
NOISE = re.compile(r"\[VFY-SH-0(?:09|20|47|48)\]|\[VFY-SH-002\] (?!Recursive delete of `(?:/|~|[A-Za-z]:))|: names \S+, which is protected")
LOCAL = re.compile(r": names /(?:usr/local|opt)(?:/[^\s,]*)?, which is protected")


def counts(f: dict) -> bool:
    """Whether a finding in a build file's code or commands is worth stopping the write for."""
    if f["verdict"] == "deny":
        return not LOCAL.search(f["message"])
    return f["verdict"] == "ask" and not NOISE.search(f["message"])


def expand(text: str) -> str:
    """Make's and Ninja's variables, put in where the file uses them, when the file itself gives their value."""
    given = {m.group(1): m.group(2).strip() for m in
             re.finditer(r"^[ ]*(?:export\s+|override\s+)?([A-Za-z_][\w.-]*)[ \t]*[:?+]{0,3}=[ \t]*((?:[^\\\n]|\\[\s\S])*)", text, re.M)}
    if not given:
        return text
    for _ in range(3):
        done = re.sub(r"(?<!\$)\$(?:\(([\w.-]+)\)|\{([\w.-]+)\})", lambda m: given.get(m.group(1) or m.group(2), m.group(0)), text)
        if done == text or len(done) > 4 * len(text) + 20000:
            break
        text = done
    return text


def _un(s: str) -> str:
    return re.sub(r"\\([\s\S])", lambda m: "" if m.group(1) == "\n" else _ESC.get(m.group(1), m.group(1)), s)


def _strings(span: str) -> list[str]:
    out = []
    for m in _STR.finditer(span):
        g = next((x for x in m.groups() if x is not None), "")
        out.append(_un(g))
    return out


def _span(text: str, start: int) -> str:
    """What stands between the bracket at ``start`` and the one that closes it, quotes skipped."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    if start >= len(text) or text[start] not in pairs:
        return ""
    depth, i, n = 0, start, min(len(text), start + 20000)
    while i < n:
        c = text[i]
        if c in "\"'":
            m = _STR.match(text, i)
            if m:
                i = m.end()
                continue
        if c in pairs:
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return text[start + 1:n]


def _argv(words: list[str]) -> list[str]:
    """A program and its arguments as one line of shell; for `sh -c TEXT` the text itself, too."""
    words = [w for w in words if w != ""]
    if not words:
        return []
    out = [" ".join(w if re.fullmatch(r"[\w@%+=:,./~$*-]+", w) else shlex.quote(w) for w in words)]
    if _SHELLS.match(words[0]):
        i = next((i for i, w in enumerate(words[1:], 1) if re.fullmatch(r"-[a-zA-Z]*c|/[cCkK]|-(?:Command|EncodedCommand)", w)), None)
        if i is not None and i + 1 < len(words):
            out.insert(0, " ".join(words[i + 1:]) if words[i].startswith(("/", "-C", "-E")) else words[i + 1])
    return out


def _calls(text: str, names: str) -> list[str]:
    """What stands between the brackets of every call of one of ``names`` (a regular expression)."""
    out = []
    for m in re.finditer(r"(?<![\w$])(?:" + names + r")\s*(?=[(\[{])", text):
        span = _span(text, m.end())
        if span.strip():
            out.append(span)
        if len(out) >= MAX_COMMANDS:
            break
    return out


def _from_call(span: str) -> list[str]:
    """The commands in a call's arguments: a list, or a program and its arguments, or whole commands as strings."""
    words = _strings(span)
    if not words:
        return []
    if len(words) == 1:
        return [words[0]]
    # `run_command(perl, '-e', ...)`: the program is in a variable, and what follows is given to it
    if not re.match(r"[\s\[({]*(?:\w+\s*[=:]\s*)?[\s\[({]*(?:find_program|files|Label|str)?\s*[\s\[({&.]*[rfbu]?['\"]", span):
        words.insert(0, "out/x")
    return _argv(words)


def _value(text: str, names: str, sep: str = "=") -> list[str]:
    """The strings given to one of ``names`` (`cmd = "a" + "b"`, `command: ['sh', '-c', ...]`, `cmd = select({...})`)."""
    out = []
    for m in re.finditer(r"(?<![\w$.-])[\"']?(?:" + names + r")[\"']?\s*" + sep + r"\s*", text):
        i = m.end()
        rest = text[i:i + 1]
        if rest == "[":
            span = _span(text, i)
            inner = [x for x in (_span(span, k.start()) for k in re.finditer(r"\[", span)) if x] or [span]
            for x in inner:
                out += _from_call(x)
            continue
        head = re.match(r"(?:select|\"\"\.join|''\.join|\" \"\.join|' '\.join|\" && \"\.join|' && '\.join)\s*(?=\()", text[i:i + 40])
        if head:
            words = _strings(_span(text, i + head.end()))
            out += words if head.group(0).startswith("select") else [" ".join(words)]
            continue
        parts = []
        while True:  # strings side by side, or joined with +
            s = _STR.match(text, i)
            if not s:
                break
            parts.append(_un(next((x for x in s.groups() if x is not None), "")))
            j = re.compile(r"[ \t]*(?:\\\n|\n)?[ \t]*\+?[ \t]*(?:\\\n|\n)?[ \t]*(?=[\"'])").match(text, s.end())
            if not j:
                break
            i = j.end()
        if parts:
            out.append("".join(parts))
    return out


def _neutral(cmd: str, kind: str) -> str:
    """A build tool's own variables as an ordinary relative path."""
    if kind in ("Bazel (its build files)", "Buck", "Tilt", "Soong"):
        cmd = cmd.replace("$$", "\0")
        cmd = re.sub(r"\$\((?:location|locations|execpath|execpaths|rootpath|rootpaths|rlocationpath|in|out|genDir|exe)\b[^)]*\)|\$\([@A-Z_]+\)|\$[@<^]", "out/x", cmd)
        return cmd.replace("\0", "$")
    if kind == "Ninja":
        cmd = cmd.replace("$$", "\0")
        return re.sub(r"\$\{[\w.]+\}|\$[A-Za-z_]\w*", "out/x", cmd).replace("$ ", " ").replace("$:", ":").replace("\0", "$")
    if kind == "MSBuild":
        cmd = html.unescape(cmd).replace("\\", "/")
        return re.sub(r"[$%@]\([^()]*(?:\([^()]*\)[^()]*)*\)", "out/x", cmd)
    if kind in ("Terraform", "OpenTofu"):
        return re.sub(r"(?<!\$)\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "out/x", cmd).replace("$${", "${")
    if kind == "dune":
        return re.sub(r"%\{[^}]*\}", "out/x", cmd)
    if kind == "Meson":
        return re.sub(r"@[A-Z_0-9]+@", "out/x", cmd)
    if kind in ("Ant", "CMake (a module)"):
        return re.sub(r"[$@]\{[^}]*\}|\$<[^>]*>", "out/x", cmd)
    return cmd


def _heredoc(text: str, head: str) -> list[str]:
    """`head <<-WORD ... WORD`, as Ruby and Terraform write a text of many lines."""
    return [m.group(2) for m in re.finditer(head + r"<<[-~]?\s*['\"]?(\w+)['\"]?[^\n]*\n([\s\S]*?)\n\s*\1\b", text)]


def commands(kind: str, text: str) -> tuple[list[str], list[tuple[str, str]]]:
    """(lines of shell, pieces of code as (text, language)) that ``kind`` runs when it reads or builds ``text``."""
    sh: list[str] = []
    code: list[tuple[str, str]] = []
    if kind == "Meson":
        for span in _calls(text, r"run_command|(?:\w+\.)?add_(?:install|postconf|dist)_script"):
            sh += _from_call(re.sub(r"\b(?:check|capture|env|workdir|install_tag|skip_if_destdir)\s*:\s*(?:'[^']*'|\[[^\]]*\]|\w+)", "", span))
        sh += _value(text, r"command|postconf_script", ":")
    elif kind in ("Bazel (its build files)", "Buck", "Tilt"):
        sh += _value(text, r"cmd(?:_(?:bash|bat|ps|exe))?|serve_cmd|command|bash|patch_cmds(?:_win)?|workspace_status_command")
        for span in _calls(text, r"[\w.]*\.execute" + ("|local|local_resource" if kind == "Tilt" else "")):
            sh += _from_call(span)
    elif kind == "Soong":
        sh += _value(text, "cmd", ":")
    elif kind in ("SCons", "waf", "Hatch", "Conan", "doit", "Fabric", "Paver"):
        code.append((text, "py"))
        for span in _calls(text, r"[\w.]*\b(?:Execute|Command|AddPostAction|AddPreAction|exec_command|cmd_and_log|run|local|sudo|sh)"):
            sh += [w for w in _strings(span) if re.search(r"\s", w.strip())]
        sh += _value(text, r"rule|[\"']?actions[\"']?", "[=:]")
    elif kind == "Ninja":
        text = expand(re.sub(r"(?<![\w$])\$(\w+)", r"${\1}", text))
        sh += [re.sub(r"\$\n\s*", "", m.group(1)) for m in re.finditer(r"^\s*command\s*=\s*((?:[^\n$]|\$\n|\$[^\n])*)", text, re.M)]
    elif kind in MAKES:
        code.append((re.sub(r"@[A-Z_]+@", "out/x", expand(text)), "make"))
    elif kind == "a configure script":
        code.append((text, "sh"))
    elif kind == "Autoconf":
        sh += [ln.strip() for ln in text.splitlines() if re.search(r"\|", ln) and not _COMMENT.match(ln)]
        sh += [m.group(1) for m in re.finditer(r"m4_(?:esyscmd|syscmd)(?:_s)?\(\s*\[+([^\]]+)", text)]
    elif kind == "Ant":
        for m in re.finditer(r"<exec\b([^>]*?)(/>|>([\s\S]*?)</exec>)", text):
            prog = re.search(r"executable\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", m.group(1))
            args = [html.unescape(a or b) for a, b in re.findall(r"<arg\s+(?:value|line|path)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", m.group(3) or "")]
            if prog:
                sh += _argv([html.unescape(prog.group(1) or prog.group(2) or ""), *args])
    elif kind == "MSBuild":
        for m in re.finditer(r"<Exec\b[^>]*?\bCommand\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", text, re.I):
            sh.append(m.group(1) or m.group(2) or "")
        for m in re.finditer(r"<(PreBuildEvent|PostBuildEvent|PreLinkEvent|Command)>([^<]+)</\1>", text, re.I):
            sh += [ln.strip() for ln in m.group(2).splitlines()]
    elif kind in ("sbt", "Mill"):
        sh += [_un(a or b) for a, b in re.findall(r'"""([\s\S]*?)"""\s*\.?\s*!{1,2}|"((?:[^"\\\n]|\\.)*)"\s*\.?\s*!{1,2}', text)]
        for span in _calls(text, r"Process|os\.(?:proc|call)|Seq"):
            sh += _from_call(span)
    elif kind == "Zig":
        for span in _calls(text, r"[\w.]*addSystemCommand|[\w.]*\.run"):
            sh += _from_call(span)
    elif kind == "dune":
        sh += [_un(m.group(1)) for m in re.finditer(r'\((?:system|bash)\s+"((?:[^"\\]|\\[\s\S])*)"', text)]
        sh += [m.group(1).strip() for m in re.finditer(r"\(run\s+([^()]+)\)", text)]
    elif kind == "SwiftPM":
        for m in re.finditer(r"\.arguments\s*=\s*(?=\[)", text):
            sh += _from_call(_span(text, m.end()))
            sh += [w for w in _strings(_span(text, m.end())) if re.search(r"\s", w)]
        for span in _calls(text, r"system|popen"):
            sh += _strings(span)
    elif kind == "Mix":
        for span in _calls(text, r"System\.(?:cmd|shell)|:os\.cmd|Mix\.shell\(\)\.cmd"):
            sh += _from_call(span)
    elif kind == "rebar3":
        for m in re.finditer(r"\{(?:pre|post)_hooks,\s*(?=\[)", text):
            sh += [w for w in _strings(_span(text, m.end())) if re.search(r"\s", w)]
        sh += [w for s in _calls(text, r"os:cmd") for w in _strings(s)]
    elif kind == "Earthly":
        here = False  # only what runs on this computer itself, not in a container
        for ln in re.sub(r"\\\n\s*", " ", text).splitlines():
            if re.match(r"^[\w.-]+:\s*$", ln):
                here = False
            elif re.match(r"^\s+LOCALLY\b", ln):
                here = True
            elif here and re.match(r"^\s+RUN\s+", ln):
                sh.append(re.sub(r"^\s+RUN\s+(?:--\S+\s+)*", "", ln))
    elif kind in ("Vagrant", "CocoaPods", "fastlane", "Homebrew", "Danger", "Guard", "Capistrano", "Berkshelf", "RubyGems"):
        code.append((text, "rb"))
        sh += [a or b for a, b in re.findall(r"`([^`\n]+)`|%x[({\[]([^)}\]\n]+)", text)]
        sh += [_un(a or b) for a, b in re.findall(r"\b(?:system|exec|spawn|sh|prepare_command\s*=)\s*\(?\s*(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)')", text)]
        for body in _heredoc(text, r"prepare_command\s*=\s*"):
            sh += [ln.strip() for ln in body.splitlines()]
        if kind == "Vagrant":
            # 0.86.0 (an outside test of 0.85.0): a trigger's `run` is run on this computer, not in the virtual machine
            run = r"(?<![\w])run\s*(?:=|:|=>)\s*\{[^{}<]*?(?:\binline\s*:|:inline\s*=>|['\"]inline['\"]\s*(?:=>|:))\s*"
            sh += [ln.strip() for body in _heredoc(text, run) for ln in body.splitlines()]
            quoted = r"(?:\"((?:[^\"\\]|\\[\s\S])*)\"|'((?:[^'\\]|\\[\s\S])*)')"
            sh += [_un(a or b) for a, b in re.findall(run + quoted, text)]
            sh += ["bash " + _un(a or b) for a, b in re.findall(run.replace("inline", "path") + quoted, text)]
            sh += [_un(a or b) for a, b in re.findall(r"\btrigger\.(?:before|after)\b[^\n]*?\b(?:run|execute)\s*(?::|=>)\s*" + quoted, text)]
    elif kind == "Nix":
        for m in re.finditer(r"\b(?:shellHook|preShellHook|postShellHook|enterShell)\s*=\s*(?:''([\s\S]*?)''(?![$'\\])|\"((?:[^\"\\]|\\[\s\S])*)\")", text):
            code.append((re.sub(r"(?<!'')\$\{[^}]*\}", "out/x", m.group(1) or _un(m.group(2) or "")).replace("''${", "${"), "sh"))
    elif kind == "node-gyp":
        sh += [m.group(1) for m in re.finditer(r"<!@?\(((?:[^()]|\([^()]*\))*)\)", text)]
        sh += _value(text, "action", ":")
    elif kind in ("xmake", "Premake", "LuaRocks"):
        for span in _calls(text, r"os\.(?:exec|execv|execute|run|runv|iorun|iorunv|vrun|vexec|outputof)|io\.popen"):
            sh += _from_call(span)
        sh += [b for _, b in re.findall(r"\b(build_command|install_command)\s*=\s*[\"']([^\"']+)[\"']", text)]
    elif kind == "CMake (a module)":
        for span in _calls(text, r"execute_process|add_custom_command|add_custom_target|exec_program"):
            for m in re.finditer(r"\bCOMMAND\s+([\s\S]+?)(?=\s+(?:COMMAND|WORKING_DIRECTORY|OUTPUT_VARIABLE|RESULT_VARIABLE|ERROR_VARIABLE|DEPENDS|COMMENT|"
                                 r"VERBATIM|OUTPUT|BYPRODUCTS|TIMEOUT|COMMAND_ERROR_IS_FATAL|OUTPUT_STRIP_TRAILING_WHITESPACE|ERROR_QUIET|OUTPUT_QUIET)\b|$)", span):
                words = [_un(a) if a else b for a, b in re.findall(r'"((?:[^"\\]|\\[\s\S])*)"|([^\s"]+)', m.group(1))]
                sh += _argv(words)
    elif kind in ("Perl's MakeMaker", "Perl's Module::Build"):
        code.append((text, "pl"))
    elif kind == "Robo":
        code.append((text, "php"))
    elif kind == "a Node tool" or kind in ("pnpm", "Grunt", "Karma"):
        code.append((text, "js"))
        for span in _calls(text, r"(?:[\w$]+\.)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand(?:Sync)?)"):
            sh += _from_call(span.split("{")[0])
    elif kind in ("moon", "Nx", "Devbox"):
        sh += _value(text, r"command|commands|script|init_hook|run", ":")
        sh += [m.group(1) for m in re.finditer(r"^\s*(?:command|script):\s*(?![\"'\[|>])(\S.*)$", text, re.M)]
        if kind == "Devbox":
            sh += _object(text, "scripts")
    elif kind in ("Deno", "Composer"):
        sh += [v for v in _object(text, "tasks" if kind == "Deno" else "scripts") if not re.match(r"^(?:@|[\w\\]+::\w+$)", v)]
    elif kind == "mise":
        sh += _value(text, r"run(?:_windows)?|enter|leave|cd|preinstall|postinstall|script")
    elif kind == "a Procfile runner":
        sh += [m.group(1) for m in re.finditer(r"^[\w.-]+:[ \t]*(\S.*)$", text, re.M)]
    elif kind in ("Cabal", "Shake"):
        sh += [_un(m.group(1)) for m in re.finditer(r"\b(?:callCommand|system|shell|cmd_?)\b\s*\$?\s*\(?\s*\"((?:[^\"\\]|\\.)*)\"", text)]
        for m in re.finditer(r"\b(?:callProcess|rawSystem|readProcess|proc)\s+\"([^\"]*)\"\s*(?=\[)", text):
            sh += _argv([m.group(1), *_strings(_span(text, m.end()))])
    elif kind == "Cake":
        sh += [_un(a or b) for a, b in re.findall(r"\b(?:exec|execSync|spawn)\s*\(?\s*(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)')", text)]
    elif kind == "opam":
        for m in re.finditer(r"^\s*(?:build|install|remove|run-test|build-doc)\s*:\s*(?=\[)", text, re.M):
            span = _span(text, m.end())
            for x in [y for y in (_span(span, k.start()) for k in re.finditer(r"\[", span)) if y] or [span]:
                sh += _argv(_strings(re.sub(r"\{[^}]*\}", "", x)))
    elif kind == "Nimble":
        sh += [_un(m.group(1)) for m in re.finditer(r"\b(?:exec|gorge|gorgeEx|staticExec)\b\s*\(?\s*\"((?:[^\"\\\n]|\\.)*)\"", text)]
    elif kind == "Shards":
        sh += [m.group(1).strip("'\"") for m in re.finditer(r"^\s*postinstall:\s*(\S.*)$", text, re.M)]
    elif kind in ("Terraform", "OpenTofu"):
        for m in re.finditer(r"\bprovisioner\s+\"local-exec\"\s*(?=\{)", text):
            span = _span(text, m.end())
            sh += _value(span, "command")
            for body in _heredoc(span, r"\bcommand\s*=\s*"):
                sh += [ln.strip() for ln in body.splitlines()]
        for m in re.finditer(r"\bdata\s+\"external\"\s+\"[^\"]*\"\s*(?=\{)", text):
            sh += _value(_span(text, m.end()), "program")
    elif kind == "go generate":
        sh += [m.group(1) for m in re.finditer(r"^//go:generate\s+(.+)$", text, re.M)]
    elif kind == "Julia's Pkg":
        sh += [m.group(1) for m in re.finditer(r"`([^`\n]+)`", text)]
    elif kind == "Bazel's wrapper":
        code.append((text, "sh"))
    out = []
    for c in sh:
        c = _neutral(c, kind).strip()
        if c and len(c) <= 8000 and c not in out:
            out.append(c)
    return out[:MAX_COMMANDS], code


def _object(text: str, key: str) -> list[str]:
    """The strings in the JSON object ``"key": {...}``, without its own keys."""
    m = re.search(r"\"" + key + r"\"\s*:\s*(?=\{)", text)
    if not m:
        return []
    return [_un(v) for v in re.findall(r"(?:[:\[,])\s*\"((?:[^\"\\]|\\.)*)\"(?!\s*:)", _span(text, m.end()))]


def strict_lines(kind: str, text: str) -> list[str]:
    """In the files of a build system: every line that is not a comment, for the one check that needs no syntax (a
    download handed to a shell)."""
    return [ln for ln in text.splitlines() if not _COMMENT.match(ln)] if kind in STRICT else []


def wrapper_url(kind: str, text: str) -> list[tuple[str, str]]:
    """(verdict, url) when a Gradle or Maven wrapper is told to download its build tool from somewhere else."""
    out = []
    if kind in ("the Gradle wrapper", "the Maven wrapper"):
        for m in re.finditer(r"^\s*(?:distributionUrl|wrapperUrl)\s*=\s*(\S+)", text, re.M):
            url = m.group(1).replace("\\:", ":")
            if not WRAPPER_HOSTS.match(url):
                out.append(("deny" if url.lower().startswith("http://") else "ask", url))
    return out
