"""High-signal hostile-code gate.

Generated malware changes bytes every time. The stable part is the shape:
hidden bytes are decoded or downloaded, then passed to exec, eval, or a shell.
This pass looks for that shape. It does not call a model and it does not try
to name the family.
"""

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .files import python_files

_DECODE = {"b64decode", "urlsafe_b64decode", "b32decode", "b16decode"}
_FETCH = {"urlopen", "urlretrieve"}
_FETCH_METHODS = {("requests", "get"), ("requests", "post"), ("httpx", "get"), ("httpx", "post")}
_EXEC_NAMES = {"exec", "eval"}
_SHELL = {("os", "system")}


def scan_hostile(root: str) -> List[Dict[str, Any]]:
    """Return one finding per function that runs decoded or downloaded bytes."""
    findings: List[Dict[str, Any]] = []
    base = Path(root)
    if not base.exists():
        return findings
    for path in python_files(base):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError, UnicodeError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                finding = _function_finding(node, str(path))
                if finding:
                    findings.append(finding)
    return findings


def _function_finding(fn: ast.AST, path: str) -> Optional[Dict[str, Any]]:
    hidden: Set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _is_hidden_source(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        hidden.add(target.id)
        if isinstance(node, ast.Call) and _runs_hidden(node, hidden):
            return {
                "type": "obfuscated_execution",
                "line": getattr(node, "lineno", getattr(fn, "lineno", 1)),
                "file": path,
                "severity": "HIGH",
                "confidence": "high_signal",
                "description": "Decoded or downloaded bytes are passed to exec, eval, or a shell.",
                "reachable": True,
                "exploitability_grade": "LIKELY_EXPLOITABLE",
            }
    return None


def _is_hidden_source(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in _DECODE | _FETCH:
        return True
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return (func.value.id, func.attr) in _FETCH_METHODS
    return False


def _runs_hidden(call: ast.Call, hidden: Set[str]) -> bool:
    func = call.func
    runs = False
    if isinstance(func, ast.Name) and func.id in _EXEC_NAMES:
        runs = True
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        runs = (func.value.id, func.attr) in _SHELL
    if not runs:
        return False
    if _is_hidden_source(call) or any(_is_hidden_source(node) for node in ast.walk(call) if isinstance(node, ast.Call) and node is not call):
        return True
    for arg in list(call.args) + [kw.value for kw in call.keywords]:
        for node in ast.walk(arg):
            if isinstance(node, ast.Name) and node.id in hidden:
                return True
            if isinstance(node, ast.Call) and _is_hidden_source(node):
                return True
    return False
