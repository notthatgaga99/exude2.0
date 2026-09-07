"""
Graph-Based Workflow for Exude2.0 MAF

This module implements the graph-based workflow orchestration using Microsoft Agent Framework patterns.
Reuses Exude2.0 infrastructure (Neo4j, Milvus, config).
"""

import logging
from typing import Dict, List, Any, Optional
import sys
from pathlib import Path

# Add exude2.0 to path to reuse infrastructure
exude2_path = Path(__file__).parent.parent.parent.parent / "exude2.0"
sys.path.insert(0, str(exude2_path))

from shared.config import get_config
from .agents import (
    CodeSecurityAgent,
    ExploitabilityGraderAgent,
    DependencyResolverAgent,
    FusionAgent
)
from .context_providers import (
    Neo4jContextProvider,
    MilvusContextProvider
)

logger = logging.getLogger(__name__)


class ExudeMAFWorkflow:
    """
    Graph-based workflow orchestrator for Exude2.0 MAF
    
    Workflow Graph:
    code_security_agent → exploitability_grader_agent → dependency_resolver_agent → fusion_agent
    """
    
    def __init__(self, agents: Dict[str, Any] = None, config: Dict[str, Any] = None):
        """Initialize workflow with agents
        
        Args:
            agents: Optional custom agents dict
            config: Optional config (reuses exude2.0 config if not provided)
        """
        # Get config from exude2.0
        self.config = config or get_config()
        
        # Initialize context providers (reuse exude2.0 infrastructure)
        try:
            self.neo4j_context = Neo4jContextProvider(self.config)
            self.milvus_context = MilvusContextProvider(self.config)
        except Exception as e:
            logger.warning(f"Context providers not available: {e}")
            self.neo4j_context = None
            self.milvus_context = None
        
        if agents is None:
            # Create default agents (context providers available via self.neo4j_context, self.milvus_context)
            self.code_security_agent = CodeSecurityAgent()
            self.exploitability_grader_agent = ExploitabilityGraderAgent()
            self.dependency_resolver_agent = DependencyResolverAgent()
            self.fusion_agent = FusionAgent()
            
            # Make context providers available to agents
            for agent in [self.code_security_agent, self.exploitability_grader_agent, 
                          self.dependency_resolver_agent, self.fusion_agent]:
                agent.neo4j_context = self.neo4j_context
                agent.milvus_context = self.milvus_context
        else:
            self.code_security_agent = agents.get("code_security")
            self.exploitability_grader_agent = agents.get("exploitability_grader")
            self.dependency_resolver_agent = agents.get("dependency_resolver")
            self.fusion_agent = agents.get("fusion")
        
        # Define workflow graph
        self.workflow_graph = {
            "code_security_agent": ["exploitability_grader_agent"],
            "exploitability_grader_agent": ["dependency_resolver_agent"],
            "dependency_resolver_agent": ["fusion_agent"]
        }
        
        # Shared context across all agents
        self.shared_context = {}
        
        logger.info("ExudeMAFWorkflow initialized")
    
    def run(self, codebase_path: str, requirements_path: str = None) -> Dict[str, Any]:
        """
        Run the complete workflow for codebase analysis
        
        Args:
            codebase_path: Path to codebase to analyze
            requirements_path: Optional path to requirements file
            
        Returns:
            Complete analysis results
        """
        logger.info(f"Starting workflow for codebase: {codebase_path}")
        
        # Initialize shared context
        self.shared_context = {
            "codebase_path": codebase_path,
            "requirements_path": requirements_path
        }
        
        # Update all agents with context
        for agent in [self.code_security_agent, self.exploitability_grader_agent, 
                      self.dependency_resolver_agent, self.fusion_agent]:
            agent.update_context(self.shared_context)
        
        results = {}
        
        # Step 1: Code Security Agent
        logger.info("Step 1: Code Security Analysis...")
        code_task = f"Analyze codebase at {codebase_path} for security vulnerabilities. Use parse_ast, analyze_data_flow, and detect_vulnerabilities tools."
        code_result = self.code_security_agent.execute(code_task, self.shared_context)
        results["code_security"] = code_result
        
        # Extract vulnerabilities for next step
        vulnerabilities = []
        tool_results = code_result.get("tool_results", {})
        if "detect_vulnerabilities" in tool_results:
            vuln_result = tool_results["detect_vulnerabilities"]
            if vuln_result.get("status") == "success":
                vulnerabilities = vuln_result.get("vulnerabilities", [])
        
        # Extract data flows
        data_flows = []
        if "analyze_data_flow" in tool_results:
            flow_result = tool_results["analyze_data_flow"]
            if flow_result.get("status") == "success":
                data_flows = flow_result.get("data_flows", [])
        
        # Update context with findings
        self.shared_context.update({
            "vulnerabilities": vulnerabilities,
            "data_flows": data_flows
        })
        
        # Step 2: Exploitability Grader Agent
        if vulnerabilities:
            logger.info("Step 2: Exploitability Grading...")
            grading_task = f"Grade {len(vulnerabilities)} vulnerabilities for exploitability. Focus on reducing false positives."
            grading_context = {
                "vulnerabilities": vulnerabilities,
                "data_flows": data_flows
            }
            grading_result = self.exploitability_grader_agent.execute(grading_task, grading_context)
            results["exploitability_grading"] = grading_result
            
            # Extract graded vulnerabilities
            graded_vulnerabilities = []
            if "grade_exploitability" in grading_result.get("tool_results", {}):
                grade_result = grading_result["tool_results"]["grade_exploitability"]
                if grade_result.get("status") == "success":
                    graded_vulnerabilities = grade_result.get("graded_vulnerabilities", [])
            
            self.shared_context.update({
                "graded_vulnerabilities": graded_vulnerabilities
            })
        else:
            logger.info("Step 2: Skipped (no vulnerabilities found)")
            results["exploitability_grading"] = {"status": "skipped", "reason": "No vulnerabilities"}
        
        # Step 3: Dependency Resolver Agent
        if requirements_path:
            logger.info("Step 3: Dependency Resolution...")
            dep_task = f"Resolve dependencies for codebase at {codebase_path} using requirements at {requirements_path}"
            dep_context = {
                "requirements_path": requirements_path,
                "codebase_path": codebase_path
            }
            dep_result = self.dependency_resolver_agent.execute(dep_task, dep_context)
            results["dependency_resolution"] = dep_result
        else:
            logger.info("Step 3: Skipped (no requirements file)")
            results["dependency_resolution"] = {"status": "skipped", "reason": "No requirements file"}
        
        # Step 4: Fusion Agent
        logger.info("Step 4: Synthesizing Findings...")
        fusion_result = self.fusion_agent.synthesize(results)
        results["fusion"] = fusion_result
        
        return {
            "status": "success",
            "codebase_path": codebase_path,
            "workflow_results": results,
            "summary": {
                "vulnerabilities_found": len(vulnerabilities),
                "graded_vulnerabilities": len(self.shared_context.get("graded_vulnerabilities", [])),
                "workflow_complete": True
            }
        }


