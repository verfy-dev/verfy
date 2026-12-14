"""Python code read by its syntax tree (0.68.0), next to scripts.py's reading of the text.

scripts.py finds the commands a Python file hands to the shell by the text around a call (``subprocess.run(...)``),
which a different spelling of the same call walks past: an alias (``import subprocess as sp``, ``from os import
system as s``), a function kept in a variable (``f = os.system``), ``getattr(os, "system")`` or ``__import__("os")``.
Python's own parser (the standard ``ast`` module: nothing to install) sees through those: each call is resolved to the
module function it reaches, and when that function runs a program, the command written in the call is checked like
any other. A call whose function is chosen by a name built while the code runs (``getattr(os, "sys" + "tem")``) is
reported as code Verfy cannot read first.

Code that does not parse (another Python version's syntax, a fragment) is left to the text reading.
"""

from __future__ import annotations

import ast
import shlex

# (module, function) pairs that start a program; the first argument is the command
RUNS = {
    ("os", "system"), ("os", "popen"), ("subprocess", "run"), ("subprocess", "call"), ("subprocess", "check_call"),
    ("subprocess", "check_output"), ("subprocess", "Popen"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput"),
    ("pty", "spawn"), ("asyncio", "create_subprocess_shell"), ("asyncio", "create_subprocess_exec"), ("commands", "getoutput"),
    ("os", "execv"), ("os", "execvp"), ("os", "execve"), ("os", "execl"), ("os", "execlp"), ("os", "spawnv"), ("os", "spawnl"),
    ("os", "posix_spawn"), ("os", "posix_spawnp"), ("shutil", "rmtree"),
}
MODULES = {m for m, _ in RUNS} | {"builtins", "importlib"}
ARGV_FIRST_IS_PATH = {("os", "execv"), ("os", "execvp"), ("os", "execve"), ("os", "execl"), ("os", "execlp"),
                      ("os", "spawnv"), ("os", "spawnl"), ("os", "posix_spawn"), ("os", "posix_spawnp")}


def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _argv(node: ast.AST) -> list[str] | None:
    if isinstance(node, (ast.List, ast.Tuple)):
        parts = [_const_str(e) for e in node.elts]
        return parts if parts and all(p is not None for p in parts) else None  # type: ignore[return-value]
    return None


class _Reader(ast.NodeVisitor):
    def __init__(self) -> None:
        self.names: dict[str, tuple[str, str | None]] = {}  # local name -> (module, function or None for the module)
        self.commands: list[tuple[int, str]] = []
        self.dynamic: list[tuple[int, str]] = []

    # imports and simple assignments give names to modules and functions
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            top = a.name.split(".")[0]
            self.names[a.asname or top] = (a.name if a.asname else top, None)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for a in node.names:
            if node.module:
                self.names[a.asname or a.name] = (node.module, a.name)

    def visit_Assign(self, node: ast.Assign) -> None:
        target = self._resolve(node.value)
        if target is not None:
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.names[t.id] = target
        self.generic_visit(node)

    def _module_of(self, node: ast.AST) -> str | None:
        """The module an expression is: a name for one, ``__import__("os")``, ``importlib.import_module("os")``."""
        if isinstance(node, ast.Name):
            v = self.names.get(node.id)
            return v[0] if v and v[1] is None else None
        if isinstance(node, ast.Call) and node.args:
            name = _const_str(node.args[0])
            f = node.func
            if isinstance(f, ast.Name) and f.id == "__import__" and name:
                return name
            if isinstance(f, ast.Attribute) and f.attr == "import_module" and self._module_of(f.value) == "importlib" and name:
                return name
        return None

    def _resolve(self, node: ast.AST) -> tuple[str, str | None] | None:
        """(module, function) an expression refers to, or None."""
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            mod = self._module_of(node.value)
            if mod is not None:
                return (mod, node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
            mod = self._module_of(node.args[0])
            if mod is not None:
                attr = _const_str(node.args[1])
                if attr is not None:
                    return (mod, attr)
                if mod.split(".")[0] in MODULES:
                    self.dynamic.append((node.lineno, f"a function of {mod}"))
        return None

    def visit_Call(self, node: ast.Call) -> None:
        target = self._resolve(node.func)
        if target is not None and target[1] is not None:
            mod, fn = target[0].split(".")[0], target[1]
            if (mod, fn) in RUNS and node.args:
                first = node.args[0]
                if (mod, fn) == ("shutil", "rmtree"):
                    path = _const_str(first)
                    if path:
                        self.commands.append((node.lineno, "rm -rf " + shlex.quote(path)))
                elif (mod, fn) in ARGV_FIRST_IS_PATH:
                    argv = _argv(node.args[1]) if len(node.args) > 1 else None
                    if argv:
                        self.commands.append((node.lineno, shlex.join(argv)))
                else:
                    text = _const_str(first)
                    argv = _argv(first)
                    if text is not None:
                        self.commands.append((node.lineno, text))
                    elif argv:
                        self.commands.append((node.lineno, shlex.join(argv)))
        self.generic_visit(node)


def read(text: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """(commands the code hands to a program, with their line; calls whose function is chosen while the code runs)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], []
    r = _Reader()
    # imports first, wherever they are, so a name used above its import (in a function) still resolves
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            r.visit(node)
    r.visit(tree)
    return list(dict.fromkeys(r.commands)), list(dict.fromkeys(r.dynamic))
