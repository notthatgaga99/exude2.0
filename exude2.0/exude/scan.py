"""The one scan a caller should use.

Grades SQL sinks with the existing exploitability grader, then always
builds the posture report (supply chain, agent reviews, actions).
Neo4j, Milvus, and the LLM are not required.
"""

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional

from exude.posture import build_posture
from exude.posture.files import python_files
from holistic_security.exploitability_grader import VulnerabilityGrader


def scan(path: str, advisory: Optional[str] = None, llm: Any = None) -> Dict[str, Any]:
    """Scan a codebase and return the posture report and graph paths.

    `llm` is optional. With no client, each path stays under investigation
    and the fix hint from the knowledge layer is the action statement.
    """
    grader = VulnerabilityGrader()
    findings = []
    for candidate in _sql_candidates(path):
        graded = grader.grade_vulnerability(candidate, {})
        if graded:
            graded["type"] = "sql_injection"
            findings.append(graded)
    report = build_posture(path, findings=findings)
    return _with_paths(report, path, advisory, llm)


def _with_paths(report: Dict[str, Any], path: str, advisory: Optional[str], llm: Any) -> Dict[str, Any]:
    from exude.graph.build import build_graph
    from exude.graph.export import to_sarif, to_vex
    from exude.graph.infer import infer_paths
    from exude.graph.knowledge import weave
    from exude.graph.paths import find_paths

    graph = build_graph(path, advisory)
    woven = []
    for item in find_paths(graph):
        judged = weave(item)
        judged["snippets"] = {node: graph.snippet(node) for node in judged.get("node_ids") or []}
        judged["kev"] = False
        woven.append(judged)
    report["paths"] = infer_paths(woven, client=llm)
    report["sarif"] = to_sarif(report["paths"])
    report["vex"] = to_vex(report["paths"], report.get("application") or "app")
    return report


def _py_files(path: Path) -> List[Path]:
    return list(python_files(path))


def _sql_candidates(root: str) -> List[Dict[str, Any]]:
    candidates = []
    base = Path(root)
    if not base.exists():
        return candidates
    for file_path in _py_files(base):
        try:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file_path))
        except (OSError, SyntaxError):
            continue
        functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        scopes = functions or [tree]
        for scope in scopes:
            source_node = _user_source(scope)
            sink_node = _sql_sink(scope)
            if source_node is None or sink_node is None:
                continue
            source_text = _segment(source, source_node)
            sink_text = _segment(source, sink_node)
            candidates.append({
                "type": "sql_injection",
                "vulnerability_type": "sql_injection",
                "severity": "HIGH",
                "file": str(file_path),
                "line": getattr(sink_node, "lineno", 1),
                "source": {
                    "code_snippet": source_text,
                    "file_path": str(file_path),
                    "line_num": getattr(source_node, "lineno", 1),
                },
                "sink": {
                    "code_snippet": sink_text,
                    "file_path": str(file_path),
                    "line_num": getattr(sink_node, "lineno", 1),
                },
                "data_flow_path": [],
            })
    return candidates


def _segment(source: str, node: ast.AST) -> str:
    segment = ast.get_source_segment(source, node)
    if segment:
        return segment
    line_no = getattr(node, "lineno", 1)
    lines = source.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _user_source(scope: ast.AST) -> Optional[ast.AST]:
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue
        text = ast.dump(node)
        if "request" in text and "get" in text:
            return node
        if isinstance(node.func, ast.Name) and node.func.id == "input":
            return node
    return None


def _sql_sink(scope: ast.AST) -> Optional[ast.AST]:
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "execute":
            return node
    return None
