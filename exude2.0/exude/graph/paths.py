"""Paths across the graph. A missing guard is the result of the query."""

from typing import Dict, List, Set

from .model import CallKind, EdgeType, Graph, NodeType

_SINK_KINDS = {
    CallKind.sql.value,
    CallKind.shell.value,
    CallKind.deserialize.value,
    CallKind.fetch.value,
    CallKind.file.value,
    CallKind.redirect.value,
}
_BENCH = {
    CallKind.sql.value: "cross_function_sql",
    CallKind.fetch.value: "ssrf_verify_off",
}
_MAX_DEPTH = 6


def _guard_kinds(graph: Graph, call: str) -> Set[str]:
    kinds = set()
    for guard in graph.inc(call, EdgeType.guards):
        kind = graph.attrs(guard).get("kind")
        if kind:
            kinds.add(kind)
    return kinds


def _trails(graph: Graph, start: str) -> List[List[str]]:
    trails = []
    stack = [(start, [start])]
    while stack:
        node, trail = stack.pop()
        if len(trail) > _MAX_DEPTH:
            continue
        for nxt in graph.out(node, EdgeType.flows_to):
            if nxt in trail:
                continue
            nxt_trail = trail + [nxt]
            trails.append(nxt_trail)
            stack.append((nxt, nxt_trail))
    return trails


def _exposed(graph: Graph, operation: str) -> str:
    if graph.inc(operation, EdgeType.exposes):
        return "confirmed"
    if not graph.meta("platform_declared"):
        return "assumed"
    return ""


def _is_id(graph: Graph, param: str) -> bool:
    name = str(graph.attrs(param).get("name") or "")
    return name == "id" or name.endswith("_id")


def _emit(found: Dict, shape: str, bench: str, nodes: List[str], entry: str, target: str,
          missing: str, exposure: str, kind: str) -> None:
    if not entry or not target:
        return
    key = (shape, entry, target)
    if key in found:
        return
    found[key] = {
        "shape": shape,
        "benchmark_shape": bench,
        "nodes": nodes,
        "node_ids": nodes,
        "edges": [],
        "missing_guard": missing,
        "entry": entry,
        "target": target,
        "exposure": exposure,
        "kind": kind,
    }


def find_paths(graph: Graph) -> List[dict]:
    """Return one path per shape, entry, and target."""
    found: Dict = {}
    for operation in graph.nodes(NodeType.operation):
        exposure = _exposed(graph, operation)
        if not exposure:
            continue
        for param in graph.out(operation, EdgeType.accepts):
            for trail in _trails(graph, param):
                kinds_on_trail = []
                for node in trail[1:]:
                    if graph.attrs(node).get("type") != NodeType.call:
                        continue
                    kind = str(graph.attrs(node).get("kind") or "")
                    guards = _guard_kinds(graph, node)
                    kinds_on_trail.append((node, kind, guards))
                for node, kind, guards in kinds_on_trail:
                    if kind in _SINK_KINDS and "parameterized" not in guards and "allowlist" not in guards:
                        _emit(
                            found, "unguarded_sink", _BENCH.get(kind, "unguarded_sink"),
                            [operation, param, node], graph.location(param), graph.location(node),
                            "parameterized" if kind == CallKind.sql.value else "allowlist",
                            exposure, kind,
                        )
                    if kind == CallKind.load.value and _is_id(graph, param) and "authz_owner" not in guards:
                        _emit(
                            found, "missing_authz", "missing_authz",
                            [operation, param, node], graph.location(param), graph.location(node),
                            "authz_owner", exposure, kind,
                        )
                prompt_nodes = [node for node, kind, _guards in kinds_on_trail if kind == CallKind.prompt.value]
                later = [item for item in kinds_on_trail if item[1] in {CallKind.shell.value, CallKind.tool.value, CallKind.fetch.value}]
                if prompt_nodes and later:
                    target = later[-1]
                    if "allowlist" not in target[2]:
                        _emit(
                            found, "agent_tool_chain", "agent_tool_chain",
                            [operation, param, prompt_nodes[0], target[0]],
                            graph.location(param), graph.location(target[0]),
                            "allowlist", exposure, target[1],
                        )

    for config in graph.nodes(NodeType.config):
        if not graph.attrs(config).get("risky"):
            continue
        readers = graph.inc(config, EdgeType.reads)
        emitted = False
        for process in readers:
            operation = graph.attrs(process).get("operation")
            if not operation:
                continue
            exposure = _exposed(graph, operation)
            if not exposure:
                continue
            _emit(
                found, "risky_config_exposed", "risky_config_exposed",
                [process, config, operation], graph.location(config), graph.location(operation),
                "risk_removed", exposure, str(graph.attrs(config).get("risk") or ""),
            )
            emitted = True
        if emitted or readers:
            continue
        for resource in graph.nodes(NodeType.resource):
            if not graph.attrs(resource).get("published"):
                continue
            _emit(
                found, "risky_config_exposed", "risky_config_exposed",
                [config, resource], graph.location(config), graph.location(resource),
                "risk_removed", "confirmed", str(graph.attrs(config).get("risk") or ""),
            )

    reached = {node for path in found.values() for node in path["nodes"]}
    for component in graph.nodes(NodeType.component):
        vulns = graph.out(component, EdgeType.has)
        if not vulns:
            continue
        purl = str(graph.attrs(component).get("name") or "")
        for call in graph.nodes(NodeType.call):
            if graph.attrs(call).get("package") != purl or call not in reached:
                continue
            _emit(
                found, "vulnerable_component_reached", "vulnerable_component_reached",
                [component, vulns[0], call], graph.location(component), graph.location(call),
                "component_not_reached", "confirmed", purl,
            )
    return list(found.values())
