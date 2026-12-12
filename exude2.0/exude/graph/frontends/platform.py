"""Declared exposure: Compose, Kubernetes, Terraform, Dockerfile, OpenAPI.

This frontend does not call a cloud API. A port is published only when a file says so.
"""

import json
import re
from pathlib import Path
from typing import List, Optional

import yaml

from ..model import EdgeType, Evidence, Graph, NodeType


def _rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _line_with(lines: List[str], token: str, start: int = 1) -> int:
    token = token.strip().strip('"').strip("'")
    for index, line in enumerate(lines, 1):
        if index >= start and token and token in line:
            return index
    return start


def _norm(path: str) -> str:
    text = path.strip()
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"\{[^}]+\}", "{}", text)
    text = re.sub(r"<[^>]+>", "{}", text)
    text = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", "{}", text)
    return text


def _add_resource(graph: Graph, key: str, rel: str, line: int, snippet: str, published: bool, paths: Optional[List[str]] = None) -> str:
    return graph.add_node(
        NodeType.resource,
        key,
        evidence=Evidence(rel, line, "platform", snippet[:200]),
        published=published,
        paths=paths or [],
    )


def _compose(graph: Graph, path: Path, root: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
    except (OSError, UnicodeError, yaml.YAMLError):
        return
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        return
    rel = _rel(root, path)
    lines = text.splitlines()
    for name, spec in data["services"].items():
        if not isinstance(spec, dict):
            continue
        published = bool(spec.get("ports"))
        privileged = bool(spec.get("privileged")) or spec.get("network_mode") == "host"
        token = ""
        if spec.get("ports"):
            first = spec["ports"][0]
            token = str(first.get("published") if isinstance(first, dict) else first)
        elif spec.get("expose"):
            first = spec["expose"][0]
            token = str(first)
        line = _line_with(lines, token) if token else 1
        snippet = lines[line - 1].strip() if 0 < line <= len(lines) else name
        _add_resource(
            graph,
            f"compose:{name}",
            rel,
            line,
            snippet,
            published=published or privileged,
        )


def _dockerfile(graph: Graph, path: Path, root: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = _rel(root, path)
    user_seen = False
    for index, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.upper().startswith("EXPOSE"):
            _add_resource(graph, f"docker:{path.name}", rel, index, line, published=True)
        if line.upper().startswith("USER"):
            user_seen = True
            if "root" in line.lower():
                _add_resource(graph, f"docker-user:{path.name}", rel, index, line, published=False)
    if lines and not user_seen:
        _add_resource(graph, f"docker-user:{path.name}", rel, 1, "no USER instruction", published=False)


def _kubernetes(graph: Graph, path: Path, root: Path, data: object, text: str) -> None:
    if not isinstance(data, dict) or "apiVersion" not in data or "kind" not in data:
        return
    rel = _rel(root, path)
    lines = text.splitlines()
    kind = data.get("kind")
    meta = data.get("metadata") or {}
    name = meta.get("name") or path.stem
    if kind == "Service":
        spec = data.get("spec") or {}
        published = spec.get("type") in {"LoadBalancer", "NodePort"}
        line = _line_with(lines, str(spec.get("type") or "Service"))
        _add_resource(graph, f"k8s:{name}", rel, line, f"Service {name}", published=published)
    elif kind == "Ingress":
        paths = []
        for rule in (data.get("spec") or {}).get("rules") or []:
            http = (rule or {}).get("http") or {}
            for item in http.get("paths") or []:
                if item.get("path"):
                    paths.append(item["path"])
        line = _line_with(lines, paths[0] if paths else "Ingress")
        _add_resource(graph, f"k8s:{name}", rel, line, f"Ingress {name}", published=True, paths=paths)
    spec_text = text
    if "privileged: true" in spec_text:
        line = _line_with(lines, "privileged:")
        _add_resource(graph, f"k8s-privileged:{name}", rel, line, "privileged: true", published=False)


def _terraform(graph: Graph, path: Path, root: Path) -> None:
    text = path.read_text(encoding="utf-8")
    rel = _rel(root, path)
    lines = text.splitlines()
    for match in re.finditer(r'resource\s+"(aws_security_group|aws_s3_bucket|aws_lb_listener)"\s+"([^"]+)"', text):
        kind, name = match.group(1), match.group(2)
        line = text[: match.start()].count("\n") + 1
        block = text[match.start(): match.start() + 800]
        published = False
        if kind == "aws_security_group" and "0.0.0.0/0" in block:
            published = True
            line = _line_with(lines, "0.0.0.0/0", line)
        elif kind == "aws_s3_bucket" and ("public-read" in block or "public_read" in block):
            published = True
        elif kind == "aws_lb_listener":
            published = True
        if published:
            _add_resource(graph, f"tf:{kind}:{name}", rel, line, lines[line - 1].strip(), published=True)


def _openapi(graph: Graph, path: Path, root: Path, data: dict) -> None:
    rel = _rel(root, path)
    lines = path.read_text(encoding="utf-8").splitlines()
    for route, item in (data.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method in ("get", "post", "put", "delete", "patch", "head", "options"):
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            line = _line_with(lines, route)
            key = f"{method.upper()} {route}"
            node = graph.add_node(
                NodeType.operation,
                key,
                evidence=Evidence(rel, line, "platform", f"{method.upper()} {route}"),
                method=method.upper(),
                path=route,
                implicit=False,
            )
            security = op.get("security", data.get("security"))
            if security == []:
                graph.attrs(node)["auth_required"] = False
            for param in list(item.get("parameters") or []) + list(op.get("parameters") or []):
                if not isinstance(param, dict) or "name" not in param:
                    continue
                where = param.get("in") or "query"
                param_id = graph.add_node(
                    NodeType.parameter,
                    f"{key}|{param['name']}|{where}",
                    evidence=Evidence(rel, line, "platform", param["name"]),
                    name=param["name"],
                    where=where,
                )
                graph.add_edge(node, param_id, EdgeType.accepts, Evidence(rel, line, "platform", param["name"]))


def _join(graph: Graph) -> None:
    published = [node for node in graph.nodes(NodeType.resource) if graph.attrs(node).get("published")]
    operations = graph.nodes(NodeType.operation)
    if len(published) == 1 and operations:
        resource = published[0]
        evidence = Evidence(
            graph.location(resource).split(":")[0] if graph.location(resource) else "",
            1,
            "platform",
            "published port, single service",
        )
        for op in operations:
            graph.add_edge(resource, op, EdgeType.exposes, evidence)
            process = graph.attrs(op).get("process")
            if process:
                graph.add_edge(resource, process, EdgeType.hosts, evidence)
        return
    by_norm = {}
    for op in operations:
        by_norm.setdefault(_norm(str(graph.attrs(op).get("path") or "")), []).append(op)
    for resource in graph.nodes(NodeType.resource):
        for route in graph.attrs(resource).get("paths") or []:
            for op in by_norm.get(_norm(route), []):
                graph.add_edge(
                    resource,
                    op,
                    EdgeType.exposes,
                    Evidence(graph.location(resource).split(":")[0], 1, "platform", f"path {route}"),
                )


def load(root: str, graph: Graph) -> None:
    base = Path(root)
    if not base.exists():
        return
    declared = False
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            declared = True
            _compose(graph, path, base)
        elif name == "dockerfile":
            declared = True
            _dockerfile(graph, path, base)
        elif path.suffix in {".tf"}:
            declared = True
            _terraform(graph, path, base)
        elif path.suffix in {".yml", ".yaml"}:
            try:
                text = path.read_text(encoding="utf-8")
                data = yaml.safe_load(text)
            except (OSError, UnicodeError, yaml.YAMLError):
                continue
            if isinstance(data, dict) and "apiVersion" in data:
                declared = True
                _kubernetes(graph, path, base, data, text)
            elif isinstance(data, dict) and "openapi" in data and "paths" in data:
                declared = True
                _openapi(graph, path, base, data)
        elif name == "openapi.json":
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and "paths" in data:
                declared = True
                _openapi(graph, path, base, data)
    graph.set_meta(platform_declared=declared)
    _join(graph)
