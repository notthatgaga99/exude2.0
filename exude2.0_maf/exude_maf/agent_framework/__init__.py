"""
Microsoft Agent Framework Integration for Exude2.0

This module provides the agent framework layer for Exude2.0 MAF.
"""

from .analyzer import ExudeMAFAnalyzer
from .agents import (
    CodeSecurityAgent,
    ExploitabilityGraderAgent,
    DependencyResolverAgent,
    FusionAgent
)
from .tools import (
    ASTParserTool,
    DataFlowAnalyzerTool,
    VulnerabilityDetectorTool,
    ExploitabilityGraderTool,
    DependencyResolverTool
)
from .workflow import ExudeMAFWorkflow
from .context_providers import (
    Neo4jContextProvider,
    MilvusContextProvider,
    RAGContextProvider
)

__all__ = [
    "ExudeMAFAnalyzer",
    "CodeSecurityAgent",
    "ExploitabilityGraderAgent",
    "DependencyResolverAgent",
    "FusionAgent",
    "ASTParserTool",
    "DataFlowAnalyzerTool",
    "VulnerabilityDetectorTool",
    "ExploitabilityGraderTool",
    "DependencyResolverTool",
    "ExudeMAFWorkflow",
    "Neo4jContextProvider",
    "MilvusContextProvider",
    "RAGContextProvider",
]


