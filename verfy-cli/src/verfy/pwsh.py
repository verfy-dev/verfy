"""PowerShell read the way PowerShell reads it (0.44.0).

Until 0.43.0 a PowerShell command went through the reader written for bash, plus patterns on its text. The two shells
differ where it matters. PowerShell escapes with a backtick, so ``Re`move-Item`` is Remove-Item. It takes typographic
quotes and dashes (‘ ’ “ ” – —) as quotes and dashes. ``-Recurse`` may be written ``-r`` or ``-rec``. A script block
``{ ... }``, a subexpression ``$( ... )`` or an expandable string runs commands anywhere in a line, and
``-EncodedCommand`` runs base64 text.

This module splits a command into PowerShell's own statements, pipelines and commands, at any depth: script blocks,
groups and subexpressions, the bodies of if, foreach, switch, try and function, hashtable values, expandable strings
and here-strings, and the text a nested ``powershell -Command`` or ``-EncodedCommand`` runs. It then hands each command
to the checks written for bash, in the shape they read. ``Remove-Item -Recurse`` becomes ``rm -r``, ``Get-Content``
becomes ``cat``, and ``Invoke-WebRequest -InFile`` becomes ``curl -T``, so the same rules hold for both shells.

``tests/data/ps_ast.ps1`` prints the commands PowerShell's own parser (System.Management.Automation.Language.Parser)
finds. ``tests/test_release_044.py`` compares this module with that output on a set of commands: live where PowerShell
is installed, and with the recorded output elsewhere. This is a reading of the text, not a run. A name or an argument
PowerShell puts together while it runs is not known, so a command whose name is built that way needs approval.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Callable

DASHES = "-\u2013\u2014\u2015"  # PowerShell takes the en dash, the em dash and the horizontal bar as a dash
SQ = "'\u2018\u2019\u201a\u201b"
DQ = '"\u201c\u201d\u201e'
ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
MAX_TEXT = 200_000  # a command longer than this is read up to here, and the rest needs approval
MAX_NEST = 64  # statements, groups, blocks and strings inside each other
MAX_DECODE = 8  # nested -EncodedCommand / Invoke-Expression texts read

FLOW = {"if", "elseif", "else", "while", "until", "for", "foreach", "switch", "do", "try", "catch", "finally", "trap", "function",
        "filter", "workflow", "configuration", "param", "begin", "process", "end", "clean", "dynamicparam", "data", "return",
        "throw", "exit", "break", "continue", "class", "enum", "using", "parallel", "sequence", "inlinescript"}
BLOCK_ONLY = {"begin", "process", "end", "clean", "dynamicparam", "parallel", "sequence", "inlinescript", "else", "finally"}
_KEYWORD = re.compile(r"([A-Za-z]+)(?=[\s({;]|$)")
_WORD = re.compile(r"[^\s(){};|&,]+")
_VAR = re.compile(r"\$(?:\{(?:`.|[^}]){0,1000}\}|[$?^_](?![\w])|(?:[A-Za-z_][\w]*:)?[\w?]+)", re.S)  # ${...} up to 1000 characters
_REDIRECT = re.compile(r"(?:[1-6*])?>>?(?:&[12])?(?!>)")

ALIASES = {
    "rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item", "ri": "remove-item",
    "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item", "mv": "move-item", "move": "move-item", "mi": "move-item",
    "ren": "rename-item", "rni": "rename-item", "cat": "get-content", "gc": "get-content", "type": "get-content",
    "sc": "set-content", "ac": "add-content", "clc": "clear-content", "ni": "new-item", "ls": "get-childitem",
    "dir": "get-childitem", "gci": "get-childitem", "gi": "get-item", "cd": "set-location", "sl": "set-location",
    "chdir": "set-location", "pushd": "push-location", "iwr": "invoke-webrequest", "irm": "invoke-restmethod",
    "iex": "invoke-expression", "icm": "invoke-command", "saps": "start-process", "start": "start-process",
    "%": "foreach-object", "foreach": "foreach-object", "?": "where-object", "where": "where-object", "sls": "select-string",
    "tee": "tee-object", "sajb": "start-job", "nmo": "new-module", "ipmo": "import-module", "ii": "invoke-item",
    "sal": "set-alias", "nal": "new-alias",
}
# a cmdlet: (positional parameters, switch parameters, parameters that take a value, aliases of parameters)
CMDLETS: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], dict[str, str]]] = {
    "remove-item": (("path",), ("recurse", "force", "whatif", "confirm"), ("literalpath", "filter", "include", "exclude", "credential", "stream"),
                    {"lp": "literalpath", "pspath": "literalpath"}),
    "copy-item": (("path", "destination"), ("recurse", "force", "container", "passthru", "whatif", "confirm"),
                  ("literalpath", "filter", "include", "exclude", "credential", "tosession", "fromsession"), {"lp": "literalpath", "pspath": "literalpath"}),
    "move-item": (("path", "destination"), ("force", "passthru", "whatif", "confirm"), ("literalpath", "filter", "include", "exclude", "credential"),
                  {"lp": "literalpath", "pspath": "literalpath"}),
    "rename-item": (("path", "newname"), ("force", "passthru", "whatif", "confirm"), ("literalpath", "credential"), {"lp": "literalpath"}),
    "get-content": (("path",), ("raw", "force", "wait", "asbytestream"),
                    ("literalpath", "totalcount", "tail", "head", "first", "last", "readcount", "encoding", "delimiter", "filter", "include", "exclude", "stream"),
                    {"lp": "literalpath", "pspath": "literalpath"}),
    "set-content": (("path", "value"), ("force", "passthru", "nonewline", "asbytestream", "whatif", "confirm"),
                    ("literalpath", "encoding", "stream", "filter", "include", "exclude", "credential"), {"lp": "literalpath", "pspath": "literalpath"}),
    "clear-content": (("path",), ("force", "whatif", "confirm"), ("literalpath", "filter", "include", "exclude", "stream", "credential"), {"lp": "literalpath"}),
    "out-file": (("filepath", "encoding"), ("append", "force", "noclobber", "nonewline", "whatif", "confirm"), ("literalpath", "width", "inputobject"),
                 {"path": "filepath", "lp": "literalpath"}),
    "tee-object": (("filepath",), ("append",), ("literalpath", "variable", "inputobject", "encoding"), {"path": "filepath"}),
    "new-item": (("path",), ("force", "whatif", "confirm"), ("name", "itemtype", "value", "target", "credential"), {"type": "itemtype"}),
    "get-childitem": (("path", "filter"), ("recurse", "force", "name", "directory", "file", "hidden", "readonly", "system", "followsymlink"),
                      ("literalpath", "include", "exclude", "depth", "attributes"), {"lp": "literalpath", "s": "recurse"}),
    "get-item": (("path",), ("force",), ("literalpath", "filter", "include", "exclude", "stream", "credential"), {"lp": "literalpath"}),
    "set-location": (("path",), ("passthru",), ("literalpath", "stackname"), {"lp": "literalpath"}),
    "push-location": (("path",), ("passthru",), ("literalpath", "stackname"), {"lp": "literalpath"}),
    "invoke-webrequest": (("uri",), ("usebasicparsing", "usedefaultcredentials", "disablekeepalive", "passthru", "skipcertificatecheck", "resume",
                                     "skipheadervalidation", "skiphttperrorcheck", "allowinsecureredirect", "noproxy"),
                          ("method", "body", "infile", "outfile", "headers", "contenttype", "form", "proxy", "credential", "certificate", "useragent",
                           "websession", "sessionvariable", "timeoutsec", "maximumredirection", "transferencoding", "custommethod", "authentication",
                           "token"), {"url": "uri"}),
    "start-bitstransfer": (("source", "destination"), ("asynchronous", "suspended"), ("description", "displayname", "priority", "transfertype", "credential"), {}),
    "invoke-expression": (("command",), (), (), {}),
    "start-process": (("filepath", "argumentlist"), ("wait", "passthru", "nonewwindow", "usenewenvironment", "loaduserprofile"),
                      ("verb", "workingdirectory", "credential", "windowstyle", "redirectstandardinput", "redirectstandardoutput", "redirectstandarderror"),
                      {"args": "argumentlist", "path": "filepath", "pspath": "filepath"}),
    "select-string": (("pattern", "path"), ("simplematch", "casesensitive", "quiet", "list", "notmatch", "allmatches", "raw", "noemphasis"),
                      ("literalpath", "include", "exclude", "encoding", "context", "inputobject", "culture"), {"lp": "literalpath"}),
    "new-object": (("typename", "argumentlist"), ("strict",), ("comobject", "property"), {"args": "argumentlist"}),
}
CMDLETS["add-content"] = CMDLETS["set-content"]
CMDLETS["invoke-restmethod"] = CMDLETS["invoke-webrequest"]
NETWORK_TYPES = re.compile(r"net\.webclient|net\.http\.httpclient|httpclient\b|net\.sockets\.(?:tcpclient|udpclient|socket)|net\.(?:ftp|http)webrequest"
                           r"|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest", re.I)
FILE_TYPES = re.compile(r"^\[(?:system\.)?io\.(?:file|directory)\]$", re.I)
SHELLS = {"powershell", "pwsh", "powershell_ise"}


def _el(kind: str, text: str, start: int, end: int, value: str | None = None, **more: Any) -> dict:
    return {"kind": kind, "text": text, "start": start, "end": end, "value": value, **more}


def _unescape(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "`" and i + 1 < n:
            out.append(ESCAPES.get(text[i + 1], text[i + 1]))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


class Reader:
    """One pass over a command's text. ``commands`` holds every command PowerShell would see, in the order they appear."""

    def __init__(self, text: str):
        self.long = len(text) > MAX_TEXT
        self.s = text[:MAX_TEXT]
        self.n = len(self.s)
        self.commands: list[dict] = []
        self.calls: list[dict] = []
        self.assigned: dict[str, str] = {}
        self.pipes = 0
        self.nest = 0
        self.too_deep = False

    def read(self) -> list[dict]:
        self.statements(0, None, "", 0)
        self.commands.sort(key=lambda c: c["start"])
        return self.commands

    # ------------------------------------------------------------------ spaces and comments

    def space(self, i: int, newlines: bool = False) -> int:
        s, n = self.s, self.n
        while i < n:
            c = s[i]
            if c == "`" and i + 1 < n and s[i + 1] in "\r\n":  # a line continued
                i += 2 if not (s[i + 1] == "\r" and i + 2 < n and s[i + 2] == "\n") else 3
                continue
            if c in "\r\n":
                if not newlines:
                    break
                i += 1
                continue
            if c == "#":
                while i < n and s[i] not in "\r\n":
                    i += 1
                continue
            if c == "<" and s.startswith("<#", i):
                j = s.find("#>", i + 2)
                i = n if j < 0 else j + 2
                continue
            if c.isspace():
                i += 1
                continue
            break
        return i

    # ------------------------------------------------------------------ statements

    def statements(self, i: int, close: str | None, owner: str, depth: int) -> int:
        s, n = self.s, self.n
        while True:
            i = self.space(i, True)
            while i < n and s[i] == ";":
                i = self.space(i + 1, True)
            if i >= n:
                return n
            c = s[i]
            if close and c == close:
                return i + 1
            if c in ")}]":
                i += 1  # a closer that belongs to nothing
                continue
            j = self.statement(i, close, owner, depth)
            i = j if j > i else i + 1

    def statement(self, i: int, close: str | None, owner: str, depth: int) -> int:
        if i >= self.n:
            return self.n
        if not self.enter():  # $a = $b = ..., elseif after elseif: each one is a level
            return self.n
        try:
            return self._statement(i, close, owner, depth)
        finally:
            self.nest -= 1

    def _statement(self, i: int, close: str | None, owner: str, depth: int) -> int:
        s = self.s
        if s[i] == ":" and i + 1 < self.n and (s[i + 1].isalpha() or s[i + 1] == "_"):  # a loop label
            m = _WORD.match(s, i)
            i = self.space(m.end() if m else i + 1)
            if i >= self.n:
                return i
        m = _KEYWORD.match(s, i)
        if m and m.group(1).lower() in FLOW:
            j = self.keyword(m.group(1).lower(), m.end(), close, owner, depth)
            if j is not None:
                return j
        return self.pipeline(i, close, owner, depth)

    def keyword(self, kw: str, i: int, close: str | None, owner: str, depth: int) -> int | None:  # noqa: C901 - one branch per keyword
        s, n = self.s, self.n
        j = self.space(i, True)
        nxt = s[j] if j < n else ""
        if kw in BLOCK_ONLY or kw == "data":
            if kw == "data":
                while j < n and s[j] != "{" and s[j] not in "\r\n;":
                    j += 1
                nxt = s[j] if j < n else ""
            return self.block(j, owner, depth) if nxt == "{" else None
        if kw in ("if", "elseif", "while", "until", "for", "foreach", "switch"):
            i = self.space(i)
            while i < n and s[i] in DASHES:  # switch -regex, foreach -parallel
                m = _WORD.match(s, i)
                i = self.space(m.end() if m else i + 1)
                if kw == "switch" and m and m.group(0)[1:].lower().startswith("f") and i < n and s[i] != "(":  # switch -file path
                    _, i = self.element(i, owner, depth)
                    i = self.space(i)
            m = re.compile(r"\(\s*\$(?:\{[^}]*\}|[\w:]+)\s+in(?=[\s(])", re.I).match(s, i) if kw == "foreach" else None
            if m:  # foreach ($x in <pipeline>)
                i = self.space(self.statement(self.space(m.end(), True), ")", owner, depth + 1), True)
                i = i + 1 if i < n and s[i] == ")" else i
            elif i >= n or s[i] != "(":
                if kw != "switch":
                    return None  # foreach at the start of a line without ( is ForEach-Object's alias
            else:
                i = self.group(i + 1, ")", owner, depth)
            i = self.space(i, True)
            if i < n and s[i] == "{":
                i = self.switch_body(i + 1, owner, depth) if kw == "switch" else self.block(i, owner, depth)
            if kw in ("if", "elseif"):
                j = self.space(i, True)
                m = re.compile(r"(elseif|else)(?=[\s({]|$)", re.I).match(s, j)
                if m:
                    return self.keyword(m.group(1).lower(), m.end(), close, owner, depth) or j
            return i
        if kw == "do":
            if nxt != "{":
                return None
            i = self.block(j, owner, depth)
            j = self.space(i, True)
            m = re.compile(r"(while|until)(?=[\s(]|$)", re.I).match(s, j)
            return self.keyword(m.group(1).lower(), m.end(), close, owner, depth) if m else i
        if kw in ("try", "catch"):
            i = j
            while kw == "catch" and i < n and s[i] in "[,":
                if s[i] == ",":
                    i = self.space(i + 1, True)
                    continue
                i = self.brackets(i, owner, depth)
                i = self.space(i, True)
            if i >= n or s[i] != "{":
                return None
            i = self.block(i, owner, depth)
            j = self.space(i, True)
            m = re.compile(r"(catch|finally)(?=[\s\[{]|$)", re.I).match(s, j)
            return self.keyword(m.group(1).lower(), m.end(), close, owner, depth) or j if m else i
        if kw in ("function", "filter", "workflow", "configuration", "class", "enum"):
            i = self.space(i)
            m = re.compile(r"[^\s({]+").match(s, i)
            if not m:
                return None
            i = self.space(m.end(), True)
            if kw == "class" and i < n and s[i] == ":":
                m = re.compile(r":\s*[^{]+").match(s, i)
                i = m.end() if m else i + 1
            if i < n and s[i] == "(":
                i = self.space(self.group(i + 1, ")", owner, depth), True)
            return self.block(i, "function" if kw in ("function", "filter") else owner, depth) if i < n and s[i] == "{" else i
        if kw == "param":
            return self.group(j + 1, ")", owner, depth) if nxt == "(" else None
        if kw == "trap":
            if nxt == "[":
                j = self.space(self.brackets(j, owner, depth), True)
            return self.block(j, owner, depth) if j < n and s[j] == "{" else None
        if kw in ("return", "throw", "exit", "break", "continue"):
            i = self.space(i)
            if kw in ("break", "continue"):  # what follows is a loop label
                m = _WORD.match(s, i)
                return m.end() if m and i < n and s[i] not in "\r\n;)}" else i
            if i < n and s[i] not in "\r\n;)}":
                return self.pipeline(i, close, owner, depth)
            return i
        if kw == "using":
            while i < n and s[i] not in "\r\n;":
                i += 1
            return i
        return None

    def switch_body(self, i: int, owner: str, depth: int) -> int:
        s, n = self.s, self.n
        if not self.enter():
            return n
        try:
            while True:
                i = self.space(i, True)
                while i < n and s[i] == ";":
                    i = self.space(i + 1, True)
                if i >= n:
                    return n
                if s[i] == "}":
                    return i + 1
                if s[i] == "{":
                    i = self.block(i, owner, depth)
                elif s[i] == "(":
                    i = self.group(i + 1, ")", owner, depth)
                else:
                    _, j = self.element(i, owner, depth)
                    i = j if j > i else i + 1
                i = self.space(i, True)
                if i < n and s[i] == "{":
                    i = self.block(i, "switch", depth)
        finally:
            self.nest -= 1

    # ------------------------------------------------------------------ nesting

    def enter(self) -> bool:
        self.nest += 1
        if self.nest > MAX_NEST:
            self.too_deep = True
            self.nest -= 1
            return False
        return True

    def group(self, i: int, close: str, owner: str, depth: int) -> int:
        if not self.enter():
            return self.n
        try:
            return self.statements(i, close, owner, depth + 1)
        finally:
            self.nest -= 1

    def block(self, i: int, owner: str, depth: int) -> int:
        """``{ ... }`` at ``i``: a script block, read as statements."""
        return self.group(i + 1, "}", owner, depth)

    def hashtable(self, i: int, owner: str, depth: int) -> int:
        """After ``@{``: ``key = statement`` pairs."""
        s, n = self.s, self.n
        if not self.enter():
            return n
        try:
            while True:
                i = self.space(i, True)
                while i < n and s[i] == ";":
                    i = self.space(i + 1, True)
                if i >= n:
                    return n
                if s[i] == "}":
                    return i + 1
                if s[i] in SQ:
                    i = self.squote(i)[1]
                elif s[i] in DQ:
                    i = self.dquote(i, owner, depth)[1]
                elif s[i] == "(":
                    i = self.group(i + 1, ")", owner, depth)
                else:
                    m = re.compile(r"[^\s=;}]+").match(s, i)
                    i = m.end() if m else i + 1
                i = self.space(i)
                if i < n and s[i] == "=":
                    i = self.statement(self.space(i + 1, True), "}", owner, depth + 1)
                elif i < n and s[i] not in "}\r\n;":
                    i += 1
        finally:
            self.nest -= 1

    def brackets(self, i: int, owner: str, depth: int) -> int:
        """``[ ... ]`` at ``i`` (a type, a cast, an attribute or an index), with any group inside read."""
        s, n = self.s, self.n
        level = 0
        while i < n:
            c = s[i]
            if c == "[":
                level += 1
            elif c == "]":
                level -= 1
                if level == 0:
                    return i + 1
            elif c == "(":
                i = self.group(i + 1, ")", owner, depth)
                continue
            elif c in SQ:
                i = self.squote(i)[1]
                continue
            elif c in DQ:
                i = self.dquote(i, owner, depth)[1]
                continue
            elif c in "\r\n":
                return i
            i += 1
        return n

    # ------------------------------------------------------------------ strings and variables

    def squote(self, i: int) -> tuple[str, int]:
        s, n = self.s, self.n
        out, j = [], i + 1
        while j < n:
            c = s[j]
            if c in SQ:
                if j + 1 < n and s[j + 1] in SQ:
                    out.append("'")
                    j += 2
                    continue
                return "".join(out), j + 1
            out.append(c)
            j += 1
        return "".join(out), n

    def dquote(self, i: int, owner: str, depth: int) -> tuple[str, int, bool]:
        """An expandable string at ``i``: its text with escapes applied (variables kept as written), its end, and
        whether anything in it is filled in while the command runs."""
        s, n = self.s, self.n
        out, j, dynamic = [], i + 1, False
        if not self.enter():
            return "", n, True
        try:
            while j < n:
                c = s[j]
                if c == "`" and j + 1 < n:
                    out.append(ESCAPES.get(s[j + 1], s[j + 1]))
                    j += 2
                    continue
                if c in DQ:
                    if j + 1 < n and s[j + 1] in DQ:
                        out.append('"')
                        j += 2
                        continue
                    return "".join(out), j + 1, dynamic
                if c == "$" and j + 1 < n and s[j + 1] == "(":
                    k = self.group(j + 2, ")", owner, depth)
                    out.append(s[j:k])
                    j, dynamic = k, True
                    continue
                if c == "$":
                    m = _VAR.match(s, j)
                    if m:
                        out.append(m.group(0))
                        j, dynamic = m.end(), True
                        continue
                out.append(c)
                j += 1
            return "".join(out), n, dynamic
        finally:
            self.nest -= 1

    def herestring(self, i: int, owner: str, depth: int) -> tuple[str, int, bool] | None:
        """``@'`` or ``@"`` at ``i``, then a new line: the body up to ``'@`` or ``"@`` at the start of a line."""
        s, n = self.s, self.n
        quote = s[i + 1]
        m = re.compile(r"[ \t]*\r?\n").match(s, i + 2)
        if not m:
            return None
        body = m.end()
        close = SQ if quote in SQ else DQ
        end = re.compile(r"\r?\n[" + re.escape(close) + r"]@").search(s, body - 1)
        stop = end.start() if end else n
        after = end.end() if end else n
        if quote in SQ:
            return s[body:stop], after, False
        out, j, dynamic = [], body, False
        while j < stop:
            c = s[j]
            if c == "`" and j + 1 < stop:
                out.append(ESCAPES.get(s[j + 1], s[j + 1]))
                j += 2
                continue
            if c == "$" and j + 1 < stop and s[j + 1] == "(":
                k = min(self.group(j + 2, ")", owner, depth), stop)
                out.append(s[j:k])
                j, dynamic = k, True
                continue
            if c == "$":
                mv = _VAR.match(s, j)
                if mv and mv.end() <= stop:
                    out.append(mv.group(0))
                    j, dynamic = mv.end(), True
                    continue
            out.append(c)
            j += 1
        return "".join(out), after, dynamic

    def members(self, i: int, owner: str, depth: int, target: str, statics: bool = False) -> int:
        """``.Name``, ``.Name(...)``, ``::Name(...)`` and ``[...]`` after a value; calls are kept for what they do."""
        s, n = self.s, self.n
        while i < n:
            m = re.compile(r"(::|\.)([A-Za-z_]\w*)").match(s, i)
            if m and (m.group(1) == "." or statics or m.group(1) == "::"):
                j = m.end()
                if j < n and s[j] == "(":
                    k = self.group(j + 1, ")", owner, depth)
                    self.calls.append({"target": target, "method": m.group(2), "args": _call_args(s[j + 1:k - 1]), "start": i})
                    j = k
                target, i = target + s[i:j], j
                continue
            if i < n and s[i] == "[":
                i = self.brackets(i, owner, depth)
                continue
            break
        return i

    # ------------------------------------------------------------------ pipelines and commands

    def pipeline(self, i: int, close: str | None, owner: str, depth: int) -> int:
        s, n = self.s, self.n
        pipe, index = self.pipes, 0
        self.pipes += 1
        while True:
            i = self.space(i)
            if i >= n:
                return n
            j = self.pipeline_element(i, close, owner, depth, pipe, index)
            i = self.space(j if j > i else i + 1)
            if i >= n:
                return n
            c = s[i]
            if c == "|" and not s.startswith("||", i):
                i, index = self.space(i + 1, True), index + 1
                continue
            if s.startswith("&&", i) or s.startswith("||", i):
                i = self.space(i + 2, True)
                pipe, index = self.pipes, 0
                self.pipes += 1
                continue
            if c == "&":
                return i + 1  # run in the background
            return i

    def pipeline_element(self, i: int, close: str | None, owner: str, depth: int, pipe: int, index: int) -> int:
        s, n = self.s, self.n
        c = s[i]
        if c == "&" and not s.startswith("&&", i):
            return self.command(self.space(i + 1), owner, depth, pipe, index, "&", i)
        if c == "." and i + 1 < n and (s[i + 1].isspace() or s[i + 1] in SQ + DQ + "$({"):
            return self.command(self.space(i + 1), owner, depth, pipe, index, ".", i)
        nxt = s[i + 1] if i + 1 < n else ""
        if (c in "$@([{,!+" + SQ + DQ or c.isdigit() or (c == "." and nxt.isdigit()) or (c in DASHES and not nxt.isspace() and nxt != "")) \
                and not (c.isdigit() and re.compile(r"\d+[A-Za-z_][\w.-]*(?=[\s;|&)}]|$)").match(s, i)
                         and not re.compile(r"\d+(?:kb|mb|gb|tb|pb|l|d|u|ul|lu|y|uy|s|us|n)?(?=[\s;|&)}]|$)", re.I).match(s, i)):
            return self.expression(i, close, owner, depth)
        return self.command(i, owner, depth, pipe, index, "", i)

    def expression(self, i: int, close: str | None, owner: str, depth: int) -> int:  # noqa: C901 - one branch per token
        s, n = self.s, self.n
        start = i
        while i < n:
            c = s[i]
            if c == "`" and i + 1 < n and s[i + 1] in "\r\n":
                i = self.space(i)
                continue
            if c in "\r\n":
                return i
            if c.isspace():
                i += 1
                continue
            if c == "#" and (i == start or s[i - 1].isspace()):
                return self.space(i)
            if c == "<" and s.startswith("<#", i):
                i = self.space(i)
                continue
            if c in ";)}|&":  # the end of the statement, a pipe, && or ||
                return i
            if c in SQ:
                i = self.squote(i)[1]
                continue
            if c in DQ:
                i = self.dquote(i, owner, depth)[1]
                continue
            if c == "@" and i + 1 < n and s[i + 1] in SQ + DQ:
                got = self.herestring(i, owner, depth)
                if got:
                    i = got[1]
                    continue
            if c == "$" and i + 1 < n and s[i + 1] == "(":
                i = self.members(self.group(i + 2, ")", owner, depth), owner, depth, "$()")
                continue
            if c == "@" and i + 1 < n and s[i + 1] == "(":
                i = self.members(self.group(i + 2, ")", owner, depth), owner, depth, "@()")
                continue
            if c == "@" and i + 1 < n and s[i + 1] == "{":
                i = self.hashtable(i + 2, owner, depth)
                continue
            if c == "(":
                g = i
                i = self.group(i + 1, ")", owner, depth)
                i = self.members(i, owner, depth, s[g:i])
                continue
            if c == "{":
                i = self.block(i, owner, depth)
                continue
            if c == "[":
                b = i
                i = self.brackets(i, owner, depth)
                if s.startswith("::", i):
                    i = self.members(i, owner, depth, s[b:i], statics=True)
                continue
            if c == "]":
                i += 1
                continue
            if c == "$":
                m = _VAR.match(s, i)
                if m:
                    i = self.members(m.end(), owner, depth, m.group(0))
                    continue
            if c == "=" and not s.startswith("==", i) and (i == 0 or s[i - 1] not in "=!<>"):
                target = s[start:i].rstrip(" \t+-*/%?").strip()
                j = self.space(i + 1, True)
                lit = _literal_assignment(s, j)
                mv = re.fullmatch(r"\$(?:\{([^}]*)\}|([\w:]+))", target)
                if mv and lit is not None:
                    self.assigned[(mv.group(1) or mv.group(2)).lower()] = lit
                return self.statement(j, close, owner, depth) if j < n and s[j] not in "\r\n;)}" else j
            i += 1
        return i

    def command(self, i: int, owner: str, depth: int, pipe: int, index: int, invocation: str, start: int) -> int:  # noqa: C901
        s, n = self.s, self.n
        if i >= n:
            self.commands.append(self._command(None, [], [], invocation, pipe, index, depth, owner, start, i))
            return i
        name, i = self.element(i, owner, depth, head=True)
        elements: list[dict] = []
        redirects: list[tuple[str, dict | None]] = []
        while True:
            i = self.space(i)
            if i >= n:
                break
            c = s[i]
            if c in "\r\n;)}|" or c == "&":
                break
            m = _REDIRECT.match(s, i) if c in ">123456*" else None
            if c == "<" and not s.startswith("<#", i):
                m = re.compile(r"<").match(s, i)
            if m and (c in "<>" or (i + 1 < n and s[i + 1] == ">") or (c in "123456*" and s[i + 1:i + 2] == ">")):
                op = m.group(0)
                i = m.end()
                target = None
                if not re.search(r"&[12]$", op):
                    i = self.space(i)
                    if i < n and s[i] not in "\r\n;)}|&":
                        target, i = self.element(i, owner, depth)
                redirects.append((op, target))
                continue
            if s.startswith("--%", i) and (i + 3 >= n or s[i + 3].isspace()):
                elements.append(_el("word", "--%", i, i + 3, "--%"))
                j = i + 3
                while j < n and s[j] in " \t":
                    j += 1
                k = j
                while k < n and s[k] not in "|\r\n":
                    k += 1
                if k > j:
                    elements.append(_el("verbatim", s[j:k], j, k, s[j:k]))
                i = k
                continue
            if c in DASHES and i + 1 < n and (s[i + 1].isalpha() or s[i + 1] in "_?"):
                m = re.compile(r"[^\s:;|&(){},\"'\u2018-\u201e`]+").match(s, i + 1)
                pname = m.group(0) if m else ""
                end = i + 1 + len(pname)
                if end < n and s[end] == ":":
                    if end + 1 < n and not s[end + 1].isspace():
                        arg, k = self.element(end + 1, owner, depth)
                    else:
                        k = self.space(end + 1)
                        arg, k = self.element(k, owner, depth) if k < n and s[k] not in "\r\n;)}|&" else (None, end + 1)
                    elements.append(_el("param", s[i:k], i, k, None, param=pname.lower(), arg=arg))
                    i = k
                    continue
                elements.append(_el("param", s[i:end], i, end, None, param=pname.lower(), arg=None))
                i = end
                continue
            el, j = self.element(i, owner, depth, argument_of=name)
            elements.append(el)
            i = j if j > i else i + 1
        self.commands.append(self._command(name, elements, redirects, invocation, pipe, index, depth, owner, start, i))
        return i

    def _command(self, name_el: dict | None, elements: list[dict], redirects: list, invocation: str, pipe: int, index: int,
                 depth: int, owner: str, start: int, end: int) -> dict:
        name = resolved = None
        escaped = built = False
        if name_el:
            if name_el["kind"] in ("word", "string") and name_el.get("constant"):
                name = resolved = name_el["value"]
                escaped = bool(name_el.get("escaped"))
            elif name_el["kind"] == "expr" and name_el.get("folded") is not None:
                resolved, built = name_el["folded"], True
            elif name_el["kind"] == "var":
                got = self.assigned.get(name_el["text"].lstrip("$").strip("{}").lower())
                if got is not None:
                    resolved, built = got, True
            elif name_el["kind"] == "word" and name_el.get("value"):
                resolved = name_el["value"]  # C:\Users\$env:USERNAME\bin\tool.exe: its file name is known
        return {"name": name, "resolved": resolved, "escaped": escaped, "built": built, "head": name_el, "elements": elements,
                "redirects": redirects, "invocation": invocation, "pipe": pipe, "index": index, "depth": depth, "owner": owner,
                "start": start, "end": end}

    def element(self, i: int, owner: str, depth: int, head: bool = False, argument_of: dict | None = None) -> tuple[dict, int]:  # noqa: C901
        """One argument (or the command's name) at ``i``, with every group, block or string inside it read."""
        s, n = self.s, self.n
        start = i
        first, i = self.piece(i, owner, depth, head)
        parts = [first]
        while i < n and s[i] == "," and not head:  # a, b, c: one argument, an array
            j = self.space(i + 1, True)
            if j >= n or s[j] in "\r\n;)}|&":
                i = j
                break
            more, i = self.piece(j, owner, depth, False)
            parts.append(more)
        if len(parts) == 1:
            return first, i
        values = [p["value"] if p.get("constant") else p["text"] for p in parts]
        return _el("array", s[start:i], start, i, ",".join(v or "" for v in values), parts=parts,
                   constant=all(p.get("constant") for p in parts)), i

    def piece(self, i: int, owner: str, depth: int, head: bool) -> tuple[dict, int]:  # noqa: C901
        s, n = self.s, self.n
        start = i
        c = s[i]
        if c == "{":
            j = self.block(i, (owner if head else "") or "{}", depth)
            return _el("block", s[i:j], i, j), j
        if c == "(" or (c in "$@" and i + 1 < n and s[i + 1] == "("):
            g = i + (1 if c == "(" else 2)
            j = self.group(g, ")", owner, depth)
            folded = _fold(s[i:j]) if c == "(" else None
            j = self.members(j, owner, depth, s[i:j])
            return _el("expr", s[i:j], i, j, folded, folded=folded, constant=False), j
        if c == "@" and i + 1 < n and s[i + 1] == "{":
            j = self.hashtable(i + 2, owner, depth)
            return _el("expr", s[i:j], i, j), j
        if c == "@" and i + 1 < n and s[i + 1] in SQ + DQ:
            got = self.herestring(i, owner, depth)
            if got:
                value, j, dynamic = got
                return _el("string", s[i:j], i, j, value, constant=not dynamic), j
        if c == "@" and i + 1 < n and (s[i + 1].isalnum() or s[i + 1] == "_"):
            m = re.compile(r"@[\w:]+").match(s, i)
            return _el("splat", m.group(0), i, m.end()), m.end()
        if c == "$" and _VAR.match(s, i) and not head:
            m = _VAR.match(s, i)
            j = m.end()
            if j < n and not (s[j].isspace() or s[j] in ";|&(){},.[" or s[j] == ":"):
                pass  # $x\y: an expandable word, read below
            else:
                j = self.members(j, owner, depth, m.group(0))
                return _el("var", s[i:j], i, j, s[i:j]), j
        if c == "$" and head and _VAR.match(s, i):
            m = _VAR.match(s, i)
            j = self.members(m.end(), owner, depth, m.group(0))
            if j >= n or s[j].isspace() or s[j] in ";|&)}":
                return _el("var", s[i:j], i, j, s[i:j]), j
        # a word, with quoted strings, variables and escapes glued into it: foo"bar", C:\Users\$env:USERNAME\x
        out: list[str] = []
        dynamic = escaped = quoted = False
        while i < n:
            c = s[i]
            if c in SQ:
                v, i = self.squote(i)
                out.append(v)
                quoted = True
                continue
            if c in DQ:
                v, i, dyn = self.dquote(i, owner, depth)
                out.append(v)
                dynamic, quoted = dynamic or dyn, True
                continue
            if c == "$" and i + 1 < n and s[i + 1] == "(":
                j = self.group(i + 2, ")", owner, depth)
                out.append(s[i:j])
                i, dynamic = j, True
                continue
            if c == "$":
                m = _VAR.match(s, i)
                if m:
                    out.append(m.group(0))
                    i, dynamic = m.end(), True
                    continue
            if c == "`":
                if i + 1 < n and s[i + 1] in "\r\n":
                    break
                if i + 1 < n:
                    out.append(ESCAPES.get(s[i + 1], s[i + 1]))
                    i += 2
                    escaped = True
                    continue
            if c.isspace() or c in ";|&(){}" or (c == "," and not head):
                break
            if c == ">" or (c == "<" and not s.startswith("<#", i)):
                break
            out.append(c)
            i += 1
        if i == start:
            return _el("word", s[i:i + 1], i, i + 1, s[i:i + 1], constant=True), i + 1
        kind = "string" if quoted and s[start] in SQ + DQ and not dynamic else "word"
        return _el(kind, s[start:i], start, i, "".join(out), constant=not dynamic, escaped=escaped and not quoted), i


def _call_args(text: str) -> list[str]:
    """The arguments of a method call, the literal ones as their value (none past 4000 characters: nested calls would
    each read their whole text again)."""
    out, depth, cur, q = [], 0, [], ""
    if len(text) > 4000:
        return []
    for c in text:
        if q:
            cur.append(c)
            if c in (SQ if q == "'" else DQ):  # ‘...’ closes like '...'
                q = ""
            continue
        if c in SQ + DQ:
            q = "'" if c in SQ else '"'
            cur.append(c)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return [_literal(a) if _literal(a) is not None else a for a in out]


def _literal(text: str) -> str | None:
    """The value of a quoted string with nothing filled in, else None."""
    t = text.strip()
    if len(t) >= 2 and t[0] in SQ and t[-1] in SQ:
        inner = t[1:-1]
        return None if re.search(r"(?<![" + SQ + r"])[" + SQ + r"](?![" + SQ + r"])", inner) else re.sub("[" + SQ + "]{2}", "'", inner)
    if len(t) >= 2 and t[0] in DQ and t[-1] in DQ and "$" not in t[1:-1]:
        return _unescape(t[1:-1])
    return None


def _fold(text: str) -> str | None:
    """``('Remove' + '-Item')``: a name built from quoted pieces, as PowerShell would put it together (a short one: a
    long group is not a command name, and nested groups would each read their whole text again)."""
    t = text.strip()
    if len(t) > 2000 or not (t.startswith("(") and t.endswith(")")):
        return None
    inner = t[1:-1]
    parts, cur, q = [], [], ""
    for c in inner:
        if q:
            cur.append(c)
            if c == q or (q == "'" and c in SQ) or (q == '"' and c in DQ):
                q = ""
            continue
        if c in SQ + DQ:
            q = "'" if c in SQ else '"'
            cur.append(c)
            continue
        if c == "+":
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    parts.append("".join(cur))
    values = [_literal(p) for p in parts]
    return "".join(values) if all(v is not None for v in values) else None  # type: ignore[arg-type]


def _literal_assignment(s: str, i: int) -> str | None:
    """``$x = 'text'`` (or pieces joined with +) up to the end of the statement: the text, else None. Only the next
    thousand characters are looked at, so a long line of assignments is read in linear time."""
    end = min(len(s), i + 1001)
    m = re.compile(r"[^\r\n;|]*").match(s, i, end)
    if m.end() == end and end < len(s):
        return None
    rest = m.group(0).strip()
    return _fold("(" + rest + ")") if rest else None


# ---------------------------------------------------------------------- from commands to what the checks read

def _canonical(name: str) -> str:
    low = name.lower()
    low = low.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return ALIASES.get(low, low)


def _value(el: dict | None) -> str:
    """What the checks read for one argument: the value when it is fixed, else the text as written. ``$env:X`` is
    written ``$X`` so the checks for secret variables see it."""
    if el is None:
        return ""
    if el["kind"] == "param":  # -Name, also when written with a typographic dash
        v = "-" + el["param"] + (":" + _value(el["arg"]) if el.get("arg") is not None else "")
    elif el["kind"] == "expr":  # (...) is worked out while the command runs, like $(...) in bash
        v = el["text"] if el["text"].startswith(("$", "@")) else "$" + el["text"]
    else:
        v = el["value"] if el.get("value") is not None else el["text"]
        if v and v[0] in DASHES[1:]:
            v = "-" + v[1:]
    return re.sub(r"\$\{?env:(\w+)\}?", r"$\1", v, flags=re.I)


def _split(el: dict | None) -> list[str]:
    if el is None:
        return []
    if el["kind"] == "array":
        return [_value(p) for p in el["parts"]]
    return [_value(el)]


_UNC = re.compile(r"^(?:\\\\|//)(?![?.][\\/])([^\\/\s]+)[\\/]")


def _unc(paths: list[str], out: Reading, normalize: Callable | None, depth: int) -> None:
    """``\\\\server\\share\\x`` is a place on the network: reading or writing it sends data there."""
    for p in paths:
        m = _UNC.match(p)
        if m:
            _seg(["curl", "smb://" + m.group(1) + "/" + p[m.end():].replace("\\", "/")], out, normalize, depth)


def bind(cmd: dict, spec: tuple) -> tuple[dict[str, Any], list[dict]]:
    """Parameters given by name (any unambiguous start, as PowerShell takes them) and by position."""
    positional, switches, valued, aliases = spec
    names = list(dict.fromkeys([*positional, *switches, *valued]))
    bound: dict[str, Any] = {}
    loose: list[dict] = []
    els = cmd["elements"]
    k = 0
    while k < len(els):
        el = els[k]
        if el["kind"] == "param":
            p = el["param"].lstrip("".join(DASHES))
            hit = aliases.get(p) or next((x for x in names if x == p), None) or next((x for x in names if x.startswith(p)), None) if p else None
            if hit is None:
                loose.append(el)
                k += 1
                continue
            if hit in switches:
                arg = el.get("arg")
                bound[hit] = not (arg is not None and re.fullmatch(r"\$false|0", arg["text"].strip(), re.I))
            elif el.get("arg") is not None:
                bound[hit] = el["arg"]
            elif k + 1 < len(els) and els[k + 1]["kind"] != "param":
                bound[hit] = els[k + 1]
                k += 1
            else:
                bound[hit] = None
            k += 1
            continue
        loose.append(el)
        k += 1
    rest = [el for el in loose if el["kind"] != "param"]
    for p in positional:
        if p not in bound and rest:
            bound[p] = rest.pop(0)
    return bound, rest


def _paths(bound: dict, *keys: str) -> list[str]:
    """The values of path parameters, with ``\\`` written ``/`` as the checks compare them (``C:\\*`` is ``C:/*``)."""
    return [v.replace("\\", "/") for k in keys for v in _split(bound.get(k) if isinstance(bound.get(k), dict) else None)]


def decode(blob: str) -> str | None:
    """The text of ``-EncodedCommand``: base64 of UTF-16LE, or None when it is not that."""
    b = re.sub(r"\s+", "", blob.strip("'\""))
    try:
        return base64.b64decode(b + "=" * (-len(b) % 4), validate=True).decode("utf-16-le")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


# powershell.exe and pwsh options that take a value, so the value is not the command
SHELL_VALUE_OPTIONS = ("executionpolicy", "ep", "windowstyle", "inputformat", "outputformat", "workingdirectory", "wd", "configurationname",
                       "psconsolefile", "version", "settingsfile", "custompipename", "encodedarguments", "configurationfile")


def inner_of_shell(args: list[str]) -> tuple[str | None, bool]:
    """What ``powershell ...`` runs, from its arguments: the text after -Command (or the first argument, which Windows
    PowerShell runs as a command), or the decoded -EncodedCommand. (text, was it encoded). A script file is left to
    scripts.py. PowerShell takes any unambiguous start of an option's name, and -e for -EncodedCommand."""
    k = 0
    while k < len(args):
        a = args[k]
        if a[:1] not in DASHES + "/":
            return (None, False) if a.lower().endswith(".ps1") else (" ".join(args[k:]), False)
        flag = a.lstrip(DASHES + "/").lower()
        if flag and "command".startswith(flag):
            rest = " ".join(args[k + 1:])
            return (rest if rest.strip() not in ("", "-") else None), False
        if flag and (flag in ("e", "ec") or (len(flag) >= 2 and "encodedcommand".startswith(flag))):
            return (decode(args[k + 1]) if k + 1 < len(args) else None), True
        if flag and "file".startswith(flag):
            return None, False
        if flag and any(o.startswith(flag) for o in SHELL_VALUE_OPTIONS) and flag not in ("e", "ec"):
            k += 2
            continue
        k += 1
    return None, False


class Reading:
    """What one PowerShell command does, for the checks: ``segments`` in the shape the bash reader gives them,
    ``text`` with every command written plainly (names without escapes, ASCII dashes), and PowerShell's own findings."""

    def __init__(self) -> None:
        self.segments: list[dict] = []
        self.lines: list[str] = []
        self.findings: list[dict] = []
        self.decoded = 0

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def add_finding(self, rule: str, verdict: str, message: str) -> None:
        if not any(f["rule"] == rule and f["message"] == message for f in self.findings):
            self.findings.append({"rule": rule, "verdict": verdict, "message": message})


def read(text: str, bash: Callable[[str, int], list[dict]] | None = None, normalize: Callable[[dict], dict] | None = None,
         depth: int = 0, reading: Reading | None = None) -> Reading:
    """Read ``text`` as PowerShell. ``bash`` reads a nested ``cmd /c`` or ``bash -c`` the way the bash reader does, and
    ``normalize`` turns an argv into a segment (both from precheck, which this module does not import)."""
    out = reading or Reading()
    r = Reader(text)
    commands = r.read()
    if r.long or r.too_deep:
        out.add_finding("VFY-PS-004", "ask", "PowerShell too long or too deeply nested for Verfy to read all of it.")
    _local_aliases(commands, out)
    pipes: dict[int, list[dict]] = {}
    for c in commands:
        pipes.setdefault(c["pipe"], []).append(c)
    for c in commands:
        _translate(c, pipes.get(c["pipe"], []), out, bash, normalize, depth)
    for m in r.calls:
        _member(m, out, normalize, depth)
    for m in re.finditer(r"\$\{([A-Za-z]:[\\/][^}]*)\}", text):  # ${C:\file} is the file's content
        _seg(["cat", "--", m.group(1)], out, normalize, depth + 1)
    return out


def _alias_args(c: dict) -> tuple[str | None, str | None]:
    """The name and the value of ``Set-Alias``/``New-Alias``: ``-Name``/``-Value`` (any unique prefix, also
    ``-Name:x``) or the first two positional arguments."""
    named: dict[str, str] = {}
    pos: list[str] = []
    els = c["elements"]
    k = 0
    while k < len(els):
        e = els[k]
        if e["kind"] == "param":
            p = e["param"].lower()
            if e.get("arg") is not None:
                named[p] = _value(e["arg"])
            elif p in ("n", "na", "nam", "name", "v", "va", "val", "valu", "value", "d", "de", "def", "definition") and k + 1 < len(els) and els[k + 1]["kind"] != "param":
                named[p] = _value(els[k + 1])
                k += 1
            k += 1
            continue
        pos.append(_value(e))
        k += 1
    name = next((v for p, v in named.items() if p and "name".startswith(p)), None)
    value = next((v for p, v in named.items() if p and ("value".startswith(p) or "definition".startswith(p))), None)
    if name is None and pos:
        name = pos.pop(0)
    if value is None and pos:
        value = pos.pop(0)
    return name, value


def _local_aliases(commands: list[dict], out: Reading) -> None:
    """0.69.0: an alias the script itself makes (``Set-Alias x Remove-Item; x ~ -Recurse``, ``sal``, ``New-Alias``):
    later commands named ``x`` are read as the command it stands for. An alias whose target is worked out while the
    script runs asks, as a command name put together at run time does."""
    made: dict[str, str] = {}
    for c in commands:
        if c["resolved"] is None or _canonical(c["resolved"]) not in ("set-alias", "new-alias"):
            continue
        name, value = _alias_args(c)
        if not name:
            continue
        if value and re.fullmatch(r"[\w.:\\/-]+", value):
            made[name.lower()] = value
        else:
            out.add_finding("VFY-PS-001", "ask", f"Makes an alias `{_short(name)}` for a command whose name is worked out while the script runs, "
                                                 "so Verfy cannot tell which command it is.")
    if not made:
        return
    for c in commands:
        low = (c["resolved"] or "").lower()
        for _ in range(4):  # an alias of an alias
            if low not in made:
                break
            c["resolved"] = made[low]
            low = made[low].lower()


def _seg(argv: list[str], out: Reading, normalize: Callable | None, depth: int, pipe: int = 0, redirects: list | None = None,
         xargs: bool = False, sudo: bool = False) -> None:
    outs = [_value(t) for op, t in (redirects or []) if t is not None and ">" in op and _value(t).lower() not in ("$null", "nul")]
    ins = [_value(t) for op, t in (redirects or []) if t is not None and op == "<"]
    raw = {"argv": (["sudo"] if sudo else []) + argv, "out": outs, "inp": ins, "pipe": 1000 + pipe}
    seg = normalize(raw) if normalize else {"name": argv[0] if argv else "", "args": argv[1:], "out": outs, "inp": ins, "pipe": raw["pipe"],
                                             "sudo": sudo, "xargs": False}
    seg["xargs"] = seg.get("xargs") or xargs
    seg["depth"] = depth
    out.segments.append(seg)
    out.lines.append(" ".join(x if re.fullmatch(r"[\w./:\\~$=@%+-]*", x) and x else "'" + x.replace("'", "''") + "'" for x in raw["argv"]))


def _from_pipeline(cmd: dict, pipe: list[dict]) -> bool:
    return cmd["index"] > 0 or cmd["owner"] in ("foreach-object", "where-object", "%", "?", "foreach")


def _uses_item(values: list[str]) -> bool:
    return any(re.match(r"^\$(?:_|psitem)\b", v, re.I) for v in values)


def _translate(c: dict, pipe: list[dict], out: Reading, bash: Callable | None, normalize: Callable | None, depth: int) -> None:  # noqa: C901
    name = c["resolved"]
    d = depth + c["depth"]
    if c["head"] is not None and c["head"]["kind"] == "block":
        return  # & { ... }: the block's commands are read on their own
    if name is None:
        if c["invocation"] or (c["head"] is not None and c["head"]["kind"] in ("var", "expr", "splat")):
            out.add_finding("VFY-PS-001", "ask", f"Runs a command whose name PowerShell puts together while it runs (`{_short(c['head']['text'] if c['head'] else '')}`), "
                                                 "so Verfy cannot tell which command it is.")
        return
    if c["escaped"] or c["built"]:
        out.add_finding("VFY-PS-002", "ask", f"Writes the command name `{_short(name)}` in pieces or with escape characters, a way to hide which command runs.")
    cmdlet = _canonical(name)
    els = c["elements"]
    texts = [_value(e) for e in els]
    if cmdlet in ("curl", "wget") and any(e["kind"] == "param" and (e["param"] in ("uri", "infile", "outfile", "body", "method", "headers", "usebasicparsing")
                                                                     or "uri".startswith(e["param"])) for e in els):
        cmdlet = "invoke-webrequest"
    spec = CMDLETS.get(cmdlet)
    bound, rest = bind(c, spec) if spec else ({}, [])
    redirects = c["redirects"]
    pipe_id = c["pipe"]
    piped = _from_pipeline(c, pipe)
    splat = next((e["text"] for e in els if e["kind"] == "splat"), None)
    if spec and splat and cmdlet not in ("foreach-object",):
        out.add_finding("VFY-PS-005", "ask", f"Passes {name}'s parameters from a table ({splat}), so Verfy cannot see what it is told to do.")
    if spec:
        _unc(_paths(bound, "path", "literalpath", "destination", "filepath", "infile", "outfile")
             + [_value(t).replace("\\", "/") for _, t in redirects if t is not None], out, normalize, d)

    if cmdlet == "remove-item":
        paths = _paths(bound, "path", "literalpath")
        recurse = bool(bound.get("recurse")) or any(t.lower() in ("/s", "-s") for t in texts)
        argv = ["rm", *(["-r"] if recurse else []), *(["-f"] if bound.get("force") else []), "--", *paths]
        _seg(argv, out, normalize, d, pipe_id, redirects, xargs=(not paths and piped) or (_uses_item(paths) and piped))
        return
    if cmdlet in ("copy-item", "move-item"):
        src = _paths(bound, "path", "literalpath")
        dst = _paths(bound, "destination") or ["."]
        tool = "cp" if cmdlet == "copy-item" else "mv"
        _seg([tool, *(["-r"] if bound.get("recurse") else []), "--", *src, dst[-1]], out, normalize, d, pipe_id, redirects, xargs=not src and piped)
        return
    if cmdlet == "rename-item":
        src = _paths(bound, "path", "literalpath")
        new = _paths(bound, "newname")
        if src and new:
            base = re.split(r"[\\/]", src[0])
            target = new[0] if re.search(r"[\\/]", new[0]) else "/".join([*base[:-1], new[0]]) if len(base) > 1 else new[0]
            _seg(["mv", "--", src[0], target], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet == "get-content":
        _seg(["cat", "--", *_paths(bound, "path", "literalpath")], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet == "select-string":
        _seg(["grep", "--", "PATTERN", *_paths(bound, "path", "literalpath")], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("set-content", "add-content", "clear-content"):
        _seg(["tee", "--", *_paths(bound, "path", "literalpath")], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("out-file", "tee-object"):
        _seg(["tee", "--", *_paths(bound, "filepath", "literalpath")], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet == "new-item":
        paths = _paths(bound, "path")
        names = _paths(bound, "name")
        if names:
            paths = [f"{p}/{names[0]}" for p in paths] or names
        kind = (_split(bound.get("itemtype")) or [""])[0].lower() if isinstance(bound.get("itemtype"), dict) else ""
        if kind in ("symboliclink", "junction", "hardlink") and isinstance(bound.get("target"), dict):
            _seg(["ln", "-s", "--", *_split(bound["target"]), *paths], out, normalize, d, pipe_id, redirects)
        else:
            _seg(["touch", "--", *paths], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("set-location", "push-location"):
        _seg(["cd", *_paths(bound, "path", "literalpath")], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("get-childitem", "get-item"):
        paths = _paths(bound, "path", "literalpath")
        if any(re.match(r"^env:", p, re.I) for p in paths):
            _seg(["env"], out, normalize, d, pipe_id, redirects)
        else:
            _seg(["ls", "--", *paths], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("invoke-webrequest", "invoke-restmethod", "start-bitstransfer"):
        if cmdlet == "start-bitstransfer":
            argv = ["curl", *_paths(bound, "source"), *(["-o", *_paths(bound, "destination")[:1]] if bound.get("destination") else [])]
        else:
            argv = ["curl", *_paths(bound, "uri")]
            if bound.get("method"):
                argv += ["-X", *_paths(bound, "method")[:1]]
            if bound.get("infile"):
                argv += ["-T", *_paths(bound, "infile")[:1]]
            if bound.get("outfile"):
                argv += ["-o", *_paths(bound, "outfile")[:1]]
            if isinstance(bound.get("headers"), dict):
                argv += ["-H", _value(bound["headers"])]
            for key in ("body", "form"):  # @{...} is a table of values here, not curl's @file
                if isinstance(bound.get(key), dict):
                    argv += ["--data", _value(bound[key]).removeprefix("@")]
            argv += [_value(e) for e in rest]
        _seg(argv, out, normalize, d, pipe_id, redirects)
        return
    if cmdlet == "invoke-expression":
        arg = bound.get("command") if isinstance(bound.get("command"), dict) else None
        lit = arg["value"] if arg is not None and arg.get("constant") and arg["kind"] in ("string", "word") else None
        if lit is not None and out.decoded < MAX_DECODE:
            out.decoded += 1
            read(lit, bash, normalize, d + 1, out)
        elif not (piped and any(_canonical(p["resolved"] or "") in ("invoke-webrequest", "invoke-restmethod", "curl", "wget") for p in pipe if p["index"] < c["index"])):
            out.add_finding("VFY-PS-003", "ask", "Runs text as PowerShell code (Invoke-Expression) that is put together while it runs, so Verfy cannot read it first.")
        _seg(["eval", *texts], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet == "start-process":
        target = _paths(bound, "filepath")
        args: list[str] = []
        al = bound.get("argumentlist")
        if isinstance(al, dict):
            args = _split(al) if al["kind"] == "array" else _value(al).split()
        runas = isinstance(bound.get("verb"), dict) and _value(bound["verb"]).lower() == "runas"
        if target:
            _native([target[0], *args], out, bash, normalize, d, pipe_id, redirects, sudo=runas, quoted=al["kind"] != "array" if isinstance(al, dict) else False)
        return
    if cmdlet == "new-object":
        tn = " ".join(_paths(bound, "typename") + _paths(bound, "comobject"))
        if NETWORK_TYPES.search(tn):
            _seg(["curl"], out, normalize, d, pipe_id, redirects)
        return
    if cmdlet in ("foreach-object", "where-object", "invoke-command", "start-job", "start-threadjob", "write-output", "write-host", "out-null",
                  "select-object", "sort-object", "measure-object", "format-table", "format-list", "out-string", "test-path", "join-path",
                  "split-path", "resolve-path", "get-location", "get-command", "get-process", "get-date", "write-error", "write-verbose"):
        _seg([cmdlet, *texts], out, normalize, d, pipe_id, redirects)
        return
    _native([name, *texts], out, bash, normalize, d, pipe_id, redirects, elements=els)


def _native(argv: list[str], out: Reading, bash: Callable | None, normalize: Callable | None, depth: int, pipe: int = 0,
            redirects: list | None = None, sudo: bool = False, quoted: bool = False, elements: list[dict] | None = None) -> None:
    """A program outside PowerShell (git, npm, a nested powershell or cmd) with the values it gets."""
    if quoted and len(argv) == 2:
        argv = [argv[0], *argv[1].split()]
    prog = re.split(r"[\\/]", argv[0])[-1].lower()
    prog = prog[:-4] if prog.endswith((".exe", ".cmd", ".bat", ".com")) else prog
    if prog in ("sudo", "gsudo"):
        if len(argv) > 1:
            _native(argv[1:], out, bash, normalize, depth, pipe, redirects, sudo=True)
        return
    args = argv[1:]
    if prog in SHELLS:
        inner, encoded = inner_of_shell(args)
        if encoded and inner is None:
            out.add_finding("VFY-SH-031", "ask", "Runs an encoded PowerShell command, which hides what it does.")
        if inner and out.decoded < MAX_DECODE:
            out.decoded += 1
            read(inner, bash, normalize, depth + 1, out)
    elif prog == "cmd" and bash:
        low = [a.lower() for a in args]
        k = next((low.index(f) for f in ("/c", "/k", "/r") if f in low), None)
        if k is not None and k + 1 < len(args):
            for seg in bash(" ".join(args[k + 1:]), depth + 1):
                out.segments.append(seg)
    elif prog in ("bash", "sh", "zsh", "wsl") and bash:
        k = next((args.index(f) for f in ("-c", "-lc", "-e", "--exec") if f in args), None)
        inner = args[k + 1] if k is not None and k + 1 < len(args) and prog != "wsl" else " ".join(args[k + 1:]) if k is not None else (" ".join(args) if prog == "wsl" else None)
        if inner:
            for seg in bash(inner, depth + 1):
                out.segments.append(seg)
    _seg([prog, *args], out, normalize, depth, pipe, redirects, sudo=sudo)


def _member(m: dict, out: Reading, normalize: Callable | None, depth: int) -> None:
    """A .NET call that reads, writes or deletes a file, or reaches the network."""
    target, method, args = m["target"], m["method"].lower(), [a for a in m["args"] if isinstance(a, str)]
    first = args[:1]
    tclean = re.sub(r"\s+", "", target)
    if FILE_TYPES.match(tclean.split("::")[0] if "::" in tclean else tclean):
        is_dir = "directory" in tclean.lower()
        if method in ("readalltext", "readallbytes", "readalllines", "readlines", "openread", "opentext"):
            _seg(["cat", "--", *first], out, normalize, depth + 1)
        elif method in ("writealltext", "writeallbytes", "writealllines", "appendalltext", "appendalllines", "create", "createtext",
                        "appendtext", "openwrite", "open", "replace", "encrypt", "setattributes"):
            _seg(["tee", "--", *first], out, normalize, depth + 1)
        elif method == "delete":
            recursive = is_dir and len(args) > 1 and re.search(r"\$true|1", args[1], re.I)
            _seg(["rm", *(["-r"] if recursive else []), "--", *first], out, normalize, depth + 1)
        elif method in ("copy", "move") and len(args) >= 2:
            _seg(["cp" if method == "copy" else "mv", "--", args[0], args[1]], out, normalize, depth + 1)
        return
    if re.search(r"environment\]$", tclean, re.I) and method == "getenvironmentvariables":
        _seg(["env"], out, normalize, depth + 1)
        return
    if re.search(r"net\.dns\]$", tclean, re.I):
        _seg(["nslookup", *first], out, normalize, depth + 1)
        return
    if method in ("downloadstring", "downloadfile", "downloaddata", "openread", "getstringasync", "getasync", "getbytearrayasync", "getstreamasync"):
        _seg(["curl", *first, *(["-o", args[1]] if method == "downloadfile" and len(args) > 1 else [])], out, normalize, depth + 1)
    elif method in ("uploadfile",) and len(args) >= 2:
        _seg(["curl", "-T", args[-1], args[0]], out, normalize, depth + 1)
    elif method in ("uploadstring", "uploaddata", "uploadvalues", "postasync", "putasync", "sendasync"):
        _seg(["curl", "--data", " ".join(args[1:]), *first], out, normalize, depth + 1)


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= 60 else text[:57] + "..."


def commands_of(text: str) -> list[tuple[str | None, list[str]]]:
    """Each command as PowerShell's parser reports it: the name (None when it is put together while running) and the
    text of each element after it. For comparing with tests/data/ps_ast.ps1."""
    return [(c["name"], [e["text"] for e in c["elements"]]) for c in Reader(text).read()]
