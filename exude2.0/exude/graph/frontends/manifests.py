"""Package manifests become component nodes keyed by package URL.

Versions come from a lockfile when one is present. Vulnerability edges are
added only from an advisory file the caller attaches. This module does not
contact a registry.
"""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..model import EdgeType, Evidence, Graph, NodeType

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None


def _purl(ecosystem: str, name: str, version: str = "") -> str:
    version = version.strip()
    if ecosystem == "golang" and version.startswith("v"):
        version = version[1:]
    if version and not version[:1].isdigit() and ecosystem != "generic":
        return f"pkg:{ecosystem}/{name}"
    if version:
        return f"pkg:{ecosystem}/{name}@{version}"
    return f"pkg:{ecosystem}/{name}"


def _add(graph: Graph, purl: str, rel: str, line: int, snippet: str) -> str:
    return graph.add_node(
        NodeType.component,
        purl,
        evidence=Evidence(rel, line, "manifest", snippet[:200]),
        name=purl,
    )


def _requirements(graph: Graph, path: Path, root: Path) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name, _, version = line.partition("==")
        name = name.split(">=")[0].split("<=")[0].split("~=")[0].split("!=")[0].strip()
        if not name or not name.replace("-", "").replace("_", "").replace(".", "").isalnum():
            continue
        _add(graph, _purl("pypi", name.lower(), version.strip()), rel, lineno, line)


def _package_json(graph: Graph, path: Path, root: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return
    lock_versions: Dict[str, str] = {}
    lock = path.parent / "package-lock.json"
    if lock.is_file():
        try:
            locked = json.loads(lock.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            locked = {}
        packages = locked.get("packages") or {}
        for key, spec in packages.items():
            if isinstance(spec, dict) and key.startswith("node_modules/"):
                lock_versions[key.split("node_modules/")[-1]] = str(spec.get("version") or "")
        for name, spec in (locked.get("dependencies") or {}).items():
            if isinstance(spec, dict) and spec.get("version"):
                lock_versions.setdefault(name, str(spec["version"]))
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    deps = {}
    for field in ("dependencies", "devDependencies"):
        deps.update(data.get(field) or {})
    for index, (name, constraint) in enumerate(deps.items(), 1):
        version = lock_versions.get(name, "")
        if not version and isinstance(constraint, str) and constraint[:1].isdigit():
            version = constraint
        _add(graph, _purl("npm", name, version), rel, index, f"{name}@{version or constraint}")


def _go_mod(graph: Graph, path: Path, root: Path) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        parts = raw.split()
        if len(parts) >= 2 and "/" in parts[0] and parts[1][:1] in {"v", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}:
            _add(graph, _purl("golang", parts[0], parts[1]), rel, lineno, raw.strip())


def _pom(graph: Graph, path: Path, root: Path) -> None:
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError):
        return
    root_el = tree.getroot()
    ns = ""
    if root_el.tag.startswith("{"):
        ns = root_el.tag.split("}", 1)[0] + "}"
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    for dep in root_el.findall(f".//{ns}dependency"):
        group = dep.findtext(f"{ns}groupId") or ""
        artifact = dep.findtext(f"{ns}artifactId") or ""
        version = dep.findtext(f"{ns}version") or ""
        if group and artifact:
            _add(graph, _purl("maven", f"{group}/{artifact}", version), rel, 1, f"{group}:{artifact}")


def _pyproject(graph: Graph, path: Path, root: Path) -> None:
    if tomllib is None:
        return
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    deps = (data.get("project") or {}).get("dependencies") or []
    for index, dep in enumerate(deps, 1):
        text = str(dep)
        name = text.split(">", 1)[0].split("<", 1)[0].split("=", 1)[0].split("~", 1)[0].strip()
        version = ""
        if "==" in text:
            version = text.split("==", 1)[1].split(",", 1)[0].strip()
        if name:
            _add(graph, _purl("pypi", name.lower(), version), rel, index, text)


def _advisories(graph: Graph, advisory: Optional[str]) -> None:
    if not advisory:
        return
    path = Path(advisory)
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return
    vulns = data if isinstance(data, list) else data.get("vulns") or [data]
    components = {str(graph.attrs(node).get("name", "")).lower(): node for node in graph.nodes(NodeType.component)}
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vid = str(vuln.get("id") or "")
        if not vid:
            continue
        names = []
        for affected in vuln.get("affected") or []:
            package = affected.get("package") or {}
            if package.get("name"):
                names.append(str(package["name"]).lower())
        node = graph.add_node(
            NodeType.vulnerability,
            vid,
            evidence=Evidence(path.name, 1, "manifest", vid),
            kev=bool(vuln.get("kev")),
        )
        for component, comp_node in components.items():
            short = component.rsplit("/", 1)[-1].split("@", 1)[0]
            if short in names or any(name in component for name in names):
                graph.add_edge(comp_node, node, EdgeType.has, Evidence(path.name, 1, "manifest", vid))


def _link_imports(graph: Graph, processes: Dict[str, dict]) -> None:
    modules: Dict[str, str] = {}
    for node in graph.nodes(NodeType.component):
        purl = str(graph.attrs(node).get("name") or "")
        short = purl.split("pkg:", 1)[-1]
        ecosystem, _, rest = short.partition("/")
        name = rest.split("@", 1)[0].split("/")[-1]
        if ecosystem == "pypi":
            modules[name.replace("-", "_")] = purl
            modules[name] = purl
    for record in processes.values():
        imports = record.get("imports") or {}
        for alias, module in imports.items():
            purl = modules.get(module.lower()) or modules.get(module.lower().replace("-", "_"))
            if not purl:
                continue
            for call in graph.out(record["id"], EdgeType.invokes):
                root = str(graph.attrs(call).get("package") or "")
                if root.lower() == module.lower():
                    graph.attrs(call)["package"] = purl


def load(root: str, graph: Graph, processes: Dict[str, dict], advisory: Optional[str] = None) -> None:
    base = Path(root)
    if not base.exists():
        return
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
            _requirements(graph, path, base)
        elif name == "package.json":
            _package_json(graph, path, base)
        elif name == "go.mod":
            _go_mod(graph, path, base)
        elif name == "pom.xml":
            _pom(graph, path, base)
        elif name == "pyproject.toml":
            _pyproject(graph, path, base)
    _link_imports(graph, processes)
    _advisories(graph, advisory)
