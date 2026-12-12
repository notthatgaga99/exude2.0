"""Closed vocabulary for the security graph.

Every frontend writes these node and edge types. An edge that is not in
ALLOWED_EDGES is a programming error, not a finding.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, List, Optional, Set, Tuple

import networkx as nx


class NodeType(str, Enum):
    actor = "actor"
    operation = "operation"
    parameter = "parameter"
    process = "process"
    call = "call"
    guard = "guard"
    config = "config"
    resource = "resource"
    component = "component"
    vulnerability = "vulnerability"


class EdgeType(str, Enum):
    flows_to = "flows_to"
    accepts = "accepts"
    invokes = "invokes"
    reads = "reads"
    exposes = "exposes"
    hosts = "hosts"
    depends_on = "depends_on"
    guards = "guards"
    has = "has"


class CallKind(str, Enum):
    sql = "sql"
    shell = "shell"
    deserialize = "deserialize"
    fetch = "fetch"
    file = "file"
    redirect = "redirect"
    prompt = "prompt"
    tool = "tool"
    load = "load"


class GuardKind(str, Enum):
    authn = "authn"
    authz_owner = "authz_owner"
    allowlist = "allowlist"
    parameterized = "parameterized"
    validation = "validation"


@dataclass
class Evidence:
    file: str
    line: int
    frontend: str
    snippet: str


ALLOWED_EDGES = {
    (NodeType.actor, EdgeType.flows_to, NodeType.parameter),
    (NodeType.operation, EdgeType.accepts, NodeType.parameter),
    (NodeType.parameter, EdgeType.flows_to, NodeType.call),
    (NodeType.parameter, EdgeType.flows_to, NodeType.parameter),
    (NodeType.process, EdgeType.invokes, NodeType.call),
    (NodeType.process, EdgeType.reads, NodeType.config),
    (NodeType.resource, EdgeType.exposes, NodeType.operation),
    (NodeType.resource, EdgeType.hosts, NodeType.process),
    (NodeType.component, EdgeType.depends_on, NodeType.component),
    (NodeType.guard, EdgeType.guards, NodeType.call),
    (NodeType.guard, EdgeType.guards, NodeType.operation),
    (NodeType.call, EdgeType.flows_to, NodeType.call),
    (NodeType.component, EdgeType.has, NodeType.vulnerability),
    (NodeType.resource, EdgeType.has, NodeType.vulnerability),
}


class Graph:
    """Property graph. Node ids are `type:key`, so two frontends merge."""

    def __init__(self) -> None:
        self.g = nx.MultiDiGraph()

    def set_meta(self, **attrs: object) -> None:
        self.g.graph.update(attrs)

    def meta(self, name: str, default: object = None) -> object:
        return self.g.graph.get(name, default)

    def add_node(self, node_type: NodeType, key: str, evidence: Optional[Evidence] = None, **attrs: object) -> str:
        node_id = f"{node_type.value}:{key}"
        if self.g.has_node(node_id):
            if evidence is not None:
                self.g.nodes[node_id]["evidence"].append(evidence)
            for attr, value in attrs.items():
                current = self.g.nodes[node_id].get(attr)
                if current in (None, "", []):
                    self.g.nodes[node_id][attr] = value
            return node_id
        self.g.add_node(
            node_id,
            type=node_type,
            key=key,
            evidence=[evidence] if evidence is not None else [],
            **attrs,
        )
        return node_id

    def add_edge(self, src: str, dst: str, edge_type: EdgeType, evidence: Optional[Evidence] = None) -> None:
        src_type = self.g.nodes[src]["type"]
        dst_type = self.g.nodes[dst]["type"]
        if (src_type, edge_type, dst_type) not in ALLOWED_EDGES:
            raise ValueError(f"edge not allowed: {src_type.value} -{edge_type.value}-> {dst_type.value}")
        existing = self.g.get_edge_data(src, dst, key=edge_type.value)
        if existing:
            if evidence is not None:
                existing["evidence"].append(evidence)
            return
        self.g.add_edge(
            src,
            dst,
            key=edge_type.value,
            type=edge_type,
            evidence=[evidence] if evidence is not None else [],
        )

    def nodes(self, node_type: NodeType) -> List[str]:
        return [node for node, data in self.g.nodes(data=True) if data.get("type") == node_type]

    def attrs(self, node_id: str) -> Dict[str, object]:
        return self.g.nodes[node_id]

    def out(self, node_id: str, edge_type: EdgeType) -> List[str]:
        found = []
        if node_id not in self.g:
            return found
        for _, dst, data in self.g.out_edges(node_id, data=True):
            if data.get("type") == edge_type:
                found.append(dst)
        return found

    def inc(self, node_id: str, edge_type: EdgeType) -> List[str]:
        found = []
        if node_id not in self.g:
            return found
        for src, _, data in self.g.in_edges(node_id, data=True):
            if data.get("type") == edge_type:
                found.append(src)
        return found

    def location(self, node_id: str) -> str:
        evidence: Iterable[Evidence] = self.g.nodes[node_id].get("evidence") or []
        for item in evidence:
            if item.file and item.line:
                return f"{item.file}:{item.line}"
        return ""

    def snippet(self, node_id: str) -> str:
        evidence: List[Evidence] = self.g.nodes[node_id].get("evidence") or []
        if not evidence:
            return ""
        return evidence[0].snippet
