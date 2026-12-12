"""Build the graph for one tree. Frontends do not call a model."""

from typing import Optional

from .frontends import config, manifests, platform, python_src
from .model import Graph


def build_graph(root: str, advisory: Optional[str] = None) -> Graph:
    graph = Graph()
    processes = python_src.load(root, graph)
    config.load(root, graph, processes)
    platform.load(root, graph)
    manifests.load(root, graph, processes, advisory)
    return graph
