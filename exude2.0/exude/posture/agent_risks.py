"""Static checks for AI-application mistakes called out in OWASP LLM 2026.

These are review findings, not proof of exploit:

- LLM01 prompt injection: user-controlled data is interpolated into a prompt.
- LLM03 excessive agency: a tool-shaped function can run a shell or the network
  with no allowlist in the same file.
- LLM10 improper output handling: a code-exec sink shares a function with an
  LLM call, so model output can become an instruction.
"""

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional

_LLM_HINTS = ("ollama", "openai", "langchain", "llm", "chat", "prompt")
_USER_HINTS = ("request", "input", "argv", "form", "query", "payload", "user")
_EXEC_FUNCS = {"eval", "exec"}
_SHELL_ATTRS = {("os", "system"), ("subprocess", "call"), ("subprocess", "run"), ("subprocess", "Popen")}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id.lower()
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}".lower()
    return ""


def _text_has_any(text: str, hints) -> bool:
    lowered = text.lower()
    return any(hint in lowered for hint in hints)


def _call_is_exec(node: ast.Call) -> bool:
    func = _name(node.func)
    if func in _EXEC_FUNCS:
        return True
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        pair = (node.func.value.id, node.func.attr)
        if pair in _SHELL_ATTRS:
            return True
        for keyword in node.keywords:
            if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                return True
    return False


def _is_llm_call(node: ast.Call) -> bool:
    return _text_has_any(_name(node.func), _LLM_HINTS)


def _user_in_expr(node: Optional[ast.AST]) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if _text_has_any(_name(child), _USER_HINTS):
            return True
    return False


def _scan_function(fn: ast.AST, path: str, source: str) -> List[Dict[str, Any]]:
    findings = []
    has_llm = False
    has_exec = False
    exec_line = None
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _is_llm_call(node):
            has_llm = True
        if isinstance(node, ast.Call) and _call_is_exec(node):
            has_exec = True
            exec_line = getattr(node, "lineno", getattr(fn, "lineno", 1))
        if isinstance(node, ast.JoinedStr) and _user_in_expr(node):
            findings.append(_review(
                "prompt_injection",
                getattr(node, "lineno", 1),
                path,
                "User-controlled data is interpolated into a string in this function. If that string is a prompt, this is LLM01 prompt injection.",
            ))
        if isinstance(node, (ast.BinOp,)) and isinstance(node.op, ast.Add) and _user_in_expr(node):
            findings.append(_review(
                "prompt_injection",
                getattr(node, "lineno", 1),
                path,
                "User-controlled data is concatenated into a string. Confirm it never becomes model instructions.",
            ))
    if has_llm and has_exec:
        findings.append(_review(
            "unsafe_output",
            exec_line or getattr(fn, "lineno", 1),
            path,
            "An LLM call and a code-exec sink share this function. Model output must not reach eval, exec, or a shell (LLM10).",
        ))
    return findings


def _file_has_allowlist(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if _text_has_any(_name(target), ("allow", "permit", "tool_list", "allowed_tools")):
                    return True
        if isinstance(node, ast.AnnAssign) and node.target is not None:
            if _text_has_any(_name(node.target), ("allow", "permit", "allowed_tools")):
                return True
    return False


def _scan_tools(tree: ast.AST, path: str) -> List[Dict[str, Any]]:
    if _file_has_allowlist(tree):
        return []
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        if "tool" not in node.name.lower():
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and _call_is_exec(child):
                findings.append(_review(
                    "excessive_agency",
                    node.lineno,
                    path,
                    f"{node.name} can execute a command and this file has no tool allowlist. That is LLM03 excessive agency.",
                ))
                break
    return findings


def scan_agent_risks(root: str) -> List[Dict[str, Any]]:
    """Scan Python files under root for agentic review findings."""
    findings: List[Dict[str, Any]] = []
    base = Path(root)
    if base.is_file() and base.suffix == ".py":
        files = [base]
    else:
        files = [p for p in base.rglob("*.py") if "site-packages" not in p.parts and "__pycache__" not in p.parts]
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError):
            continue
        rel = str(path)
        findings.extend(_scan_tools(tree, rel))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                findings.extend(_scan_function(node, rel, source))
    return findings


def _review(kind: str, line: int, path: str, description: str) -> Dict[str, Any]:
    return {
        "type": kind,
        "line": line,
        "file": path,
        "severity": "MEDIUM",
        "confidence": "review",
        "description": description,
        "reachable": None,
        "exploitability_grade": "POTENTIALLY_EXPLOITABLE",
    }
