"""Config keys become nodes. Secret values are not stored."""

import ast
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import yaml

from ..model import EdgeType, Evidence, Graph, NodeType

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None


def _evidence(rel: str, line: int, snippet: str) -> Evidence:
    return Evidence(rel, line, "config", snippet[:200])


def _risky(key: str, value: object) -> Optional[str]:
    name = key.lower().replace("-", "_")
    if name == "debug" and value is True:
        return "debug"
    if name in {"verify", "ssl_verify"} and value is False:
        return "tls_verify_off"
    if name in {"cors_origin", "cors_origins", "access_control_allow_origin"} and value in {"*", ["*"]}:
        return "cors"
    if name == "allowed_hosts" and value in {"*", ["*"]}:
        return "allowed_hosts"
    if name in {"secret_key", "jwt_secret"} and isinstance(value, str) and 0 < len(value) < 16:
        return "short_secret"
    return None


def _add(graph: Graph, key: str, rel: str, line: int, snippet: str, value: object) -> None:
    risk = _risky(key, value)
    graph.add_node(
        NodeType.config,
        key.lower(),
        evidence=_evidence(rel, line, snippet),
        present=True,
        risky=bool(risk),
        risk=risk,
    )


def _assign_value(node: ast.AST) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List) and all(isinstance(elt, ast.Constant) for elt in node.elts):
        return [elt.value for elt in node.elts]
    return None


def _settings(graph: Graph, path: Path, root: Path) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    except (OSError, SyntaxError, UnicodeError):
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        if not isinstance(node.targets[0], ast.Name):
            continue
        value = _assign_value(node.value)
        snippet = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else node.targets[0].id
        if isinstance(value, str) and _risky(node.targets[0].id, value) == "short_secret":
            snippet = f"{node.targets[0].id} is set"
        _add(graph, node.targets[0].id, rel, node.lineno, snippet, value)


def _dotenv(graph: Graph, path: Path, root: Path) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        value: object = raw_value.strip().strip('"').strip("'")
        if value.lower() in {"true", "false"}:
            value = value.lower() == "true"
        _add(graph, key.strip(), rel, lineno, f"{key.strip()} is set", value)


def _mapping(graph: Graph, data: object, rel: str, lines: List[str]) -> None:
    if not isinstance(data, dict):
        return
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        line = 1
        for index, text in enumerate(lines, 1):
            if key in text:
                line = index
                break
        shown = f"{key} is set" if isinstance(value, str) else f"{key}={value!r}"[:200]
        _add(graph, key, rel, line, shown, value)


def _skip_yaml(text: str, data: object) -> bool:
    if isinstance(data, dict) and ("services" in data or "apiVersion" in data or "paths" in data and "openapi" in data):
        return True
    if text.lstrip().startswith("services:"):
        return True
    return False


def load(root: str, graph: Graph, processes: Dict[str, dict]) -> None:
    base = Path(root)
    if not base.exists():
        return
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        rel = path.name
        if path.name == "settings.py" or path.name in {"config.py", "conf.py"}:
            _settings(graph, path, base)
        elif path.name == ".env" or path.name.startswith(".env."):
            _dotenv(graph, path, base)
        elif path.name == "application.properties":
            _dotenv(graph, path, base)
        elif path.suffix in {".yaml", ".yml"} and path.name not in {"docker-compose.yml", "docker-compose.yaml", "openapi.yaml", "openapi.yml"}:
            try:
                text = path.read_text(encoding="utf-8")
                data = yaml.safe_load(text)
            except (OSError, UnicodeError, yaml.YAMLError):
                continue
            if _skip_yaml(text, data):
                continue
            _mapping(graph, data, path.resolve().relative_to(base.resolve()).as_posix(), text.splitlines())
        elif path.suffix == ".json" and path.name not in {"package.json", "package-lock.json", "openapi.json"}:
            try:
                text = path.read_text(encoding="utf-8")
                data = json.loads(text)
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            _mapping(graph, data, path.resolve().relative_to(base.resolve()).as_posix(), text.splitlines())
        elif path.suffix == ".toml" and tomllib is not None:
            try:
                data = tomllib.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, tomllib.TOMLDecodeError):
                continue
            _mapping(graph, data, path.resolve().relative_to(base.resolve()).as_posix(), path.read_text(encoding="utf-8").splitlines())

    for record in processes.values():
        for key, file, line in record.get("reads") or []:
            matches = [
                node for node in graph.nodes(NodeType.config)
                if graph.attrs(node).get("key", "").lower() == key.lower()
            ]
            if not matches:
                graph.add_node(NodeType.config, key.lower(), evidence=Evidence(file, line, "config", key), present=True, risky=False)
                matches = [node for node in graph.nodes(NodeType.config) if graph.attrs(node).get("key", "").lower() == key.lower()]
            for config in matches:
                graph.add_edge(record["id"], config, EdgeType.reads, Evidence(file, line, "config", key))
