"""
Agent Tools - Wrappers for Exude2.0 Components

This module wraps Exude2.0 components as agent tools for Microsoft Agent Framework.
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
import sys

logger = logging.getLogger(__name__)

# Add parent directory to path to import from exude2.0
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent / "exude2.0"))

try:
    from exude.ast_parser.ast_parser import ASTParser
    from holistic_security.data_flow_analyzer import DataFlowAnalyzer
    from holistic_security.exploitability_grader import VulnerabilityGrader
    from exude.dependency_resolver.dependency_resolver import DependencyResolver
except ImportError as e:
    logger.warning(f"Some Exude2.0 components not available: {e}")
    # Create stubs if needed
    ASTParser = None
    DataFlowAnalyzer = None
    VulnerabilityGrader = None
    DependencyResolver = None


class AgentTool:
    """Base class for agent tools wrapping Exude2.0 components"""
    
    def __init__(self, name: str, description: str, func):
        self.name = name
        self.description = description
        self.func = func
    
    def __call__(self, *args, **kwargs):
        """Execute the tool function"""
        try:
            return self.func(*args, **kwargs)
        except Exception as e:
            logger.error(f"Tool {self.name} failed: {e}")
            return {"status": "error", "error": str(e)}


class ASTParserTool(AgentTool):
    """Tool for AST parsing using Exude2.0 ASTParser"""
    
    def __init__(self):
        if ASTParser is None:
            raise ImportError("ASTParser not available. Make sure Exude2.0 components are accessible.")
        
        # Initialize ASTParser - REQUIRES Neo4j (like exude2.0)
        # This will raise an exception if Neo4j is not available
        self.ast_parser = ASTParser()
        
        super().__init__(
            name="parse_ast",
            description="Parse Python code and extract AST structure (functions, classes, imports)",
            func=self._parse_ast
        )
    
    def _parse_ast(self, codebase_path: str) -> Dict[str, Any]:
        """Parse AST for a codebase"""
        try:
            result = self.ast_parser.parse_directory(codebase_path)
            return {
                "status": "success",
                "functions": result.get("functions", []),
                "classes": result.get("classes", []),
                "imports": result.get("imports", []),
                "file_count": len(result.get("files", [])),
                "files": result.get("files", [])
            }
        except Exception as e:
            logger.error(f"AST parsing failed: {e}")
            return {"status": "error", "error": str(e)}


class DataFlowAnalyzerTool(AgentTool):
    """Tool for data flow analysis using Exude2.0 DataFlowAnalyzer"""
    
    def __init__(self):
        if DataFlowAnalyzer is None:
            raise ImportError("DataFlowAnalyzer not available. Make sure Exude2.0 components are accessible.")
        
        # Try to initialize, but handle connection errors gracefully
        try:
            self.data_flow_analyzer = DataFlowAnalyzer()
        except Exception as e:
            logger.warning(f"DataFlowAnalyzer initialization failed: {e}")
            self.data_flow_analyzer = None
        
        super().__init__(
            name="analyze_data_flow",
            description="Analyze data flow for security vulnerabilities (taint propagation, source-to-sink paths)",
            func=self._analyze_data_flow
        )
    
    def _analyze_data_flow(self, codebase_path: str) -> Dict[str, Any]:
        """Analyze data flow for a codebase"""
        try:
            result = self.data_flow_analyzer.analyze_codebase(codebase_path)
            return {
                "status": "success",
                "vulnerabilities": result.get("vulnerabilities", []),
                "data_flows": result.get("data_flows", []),
                "vulnerability_count": len(result.get("vulnerabilities", []))
            }
        except Exception as e:
            logger.error(f"Data flow analysis failed: {e}")
            return {"status": "error", "error": str(e)}


class VulnerabilityDetectorTool(AgentTool):
    """Tool for vulnerability detection"""
    
    def __init__(self):
        if DataFlowAnalyzer is None:
            raise ImportError("DataFlowAnalyzer not available. Make sure Exude2.0 components are accessible.")
        
        # Initialize DataFlowAnalyzer - REQUIRES Neo4j (like exude2.0)
        self.data_flow_analyzer = DataFlowAnalyzer()
        
        super().__init__(
            name="detect_vulnerabilities",
            description="Detect security vulnerabilities in code (SQL injection, code injection, etc.)",
            func=self._detect_vulnerabilities
        )
    
    def _detect_vulnerabilities(self, codebase_path: str) -> Dict[str, Any]:
        """Detect vulnerabilities in a codebase"""
        try:
            result = self.data_flow_analyzer.analyze_codebase(codebase_path)
            vulnerabilities = result.get("vulnerabilities", [])
            return {
                "status": "success",
                "vulnerabilities": vulnerabilities,
                "count": len(vulnerabilities),
                "types": list(set(v.get("type", "unknown") for v in vulnerabilities))
            }
        except Exception as e:
            logger.error(f"Vulnerability detection failed: {e}")
            return {"status": "error", "error": str(e)}


class ExploitabilityGraderTool(AgentTool):
    """Tool for exploitability grading using Exude2.0 VulnerabilityGrader"""
    
    def __init__(self):
        if VulnerabilityGrader is None:
            raise ImportError("VulnerabilityGrader not available. Make sure Exude2.0 components are accessible.")
        self.vulnerability_grader = VulnerabilityGrader()
        super().__init__(
            name="grade_exploitability",
            description="Grade vulnerability exploitability and reduce false positives (EXPLOITABLE, LIKELY_EXPLOITABLE, POTENTIALLY_EXPLOITABLE)",
            func=self._grade_exploitability
        )
    
    def _grade_exploitability(self, vulnerabilities: List[Dict], data_flows: List[Dict] = None) -> Dict[str, Any]:
        """Grade exploitability for vulnerabilities"""
        try:
            if not vulnerabilities:
                return {"status": "error", "error": "No vulnerabilities provided"}
            
            graded = []
            for vuln in vulnerabilities:
                grade_result = self.vulnerability_grader.grade_vulnerability(
                    vuln,
                    data_flows=data_flows or []
                )
                graded.append({
                    **vuln,
                    "grade": grade_result.get("grade"),
                    "confidence": grade_result.get("confidence"),
                    "reasoning": grade_result.get("reasoning")
                })
            
            return {
                "status": "success",
                "graded_vulnerabilities": graded,
                "exploitable_count": sum(1 for v in graded if v.get("grade") == "EXPLOITABLE"),
                "likely_exploitable_count": sum(1 for v in graded if v.get("grade") == "LIKELY_EXPLOITABLE"),
                "potentially_exploitable_count": sum(1 for v in graded if v.get("grade") == "POTENTIALLY_EXPLOITABLE")
            }
        except Exception as e:
            logger.error(f"Exploitability grading failed: {e}")
            return {"status": "error", "error": str(e)}


class DependencyResolverTool(AgentTool):
    """Tool for dependency resolution using Exude2.0 DependencyResolver"""
    
    def __init__(self):
        if DependencyResolver is None:
            raise ImportError("DependencyResolver not available. Make sure Exude2.0 components are accessible.")
        self.dependency_resolver = DependencyResolver()
        super().__init__(
            name="resolve_dependencies",
            description="Resolve dependency conflicts and analyze CVEs (component-level resolution, wrapper generation)",
            func=self._resolve_dependencies
        )
    
    def _resolve_dependencies(self, requirements_path: str, codebase_path: str) -> Dict[str, Any]:
        """Resolve dependencies for a codebase"""
        try:
            result = self.dependency_resolver.resolve_dependencies(
                requirements_path,
                codebase_path
            )
            return {
                "status": "success",
                "conflicts": result.get("conflicts", []),
                "solutions": result.get("solutions", []),
                "cves": result.get("cves", []),
                "conflict_count": len(result.get("conflicts", []))
            }
        except Exception as e:
            logger.error(f"Dependency resolution failed: {e}")
            return {"status": "error", "error": str(e)}

