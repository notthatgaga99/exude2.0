"""
Exude2.0 Agent Framework Module

Unified Microsoft Agent Framework integration for Exude2.0
"""

from .unified_maf_analyzer import UnifiedMAFAnalyzer
from .workflow import UnifiedMAFWorkflow
from .agents import (
    BaseAgent,
    CodeSecurityAgent,
    ExploitabilityGraderAgent,
    DependencyResolverAgent,
    FusionAgent
)
from .tools import (
    AgentTool,
    ASTParserTool,
    DataFlowAnalyzerTool,
    VulnerabilityDetectorTool,
    ExploitabilityGraderTool,
    DependencyResolverTool
)

__all__ = [
    "UnifiedMAFAnalyzer",
    "UnifiedMAFWorkflow",
    "BaseAgent",
    "CodeSecurityAgent",
    "ExploitabilityGraderAgent",
    "DependencyResolverAgent",
    "FusionAgent",
    "AgentTool",
    "ASTParserTool",
    "DataFlowAnalyzerTool",
    "VulnerabilityDetectorTool",
    "ExploitabilityGraderTool",
    "DependencyResolverTool"
]
