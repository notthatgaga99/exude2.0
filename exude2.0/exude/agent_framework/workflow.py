"""
Unified MAF Workflow - Graph-based orchestration with all features

Integrates:
- Microsoft Agent Framework patterns
- All Exude2.0 components
- Guardrails
- Performance optimizations
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
import sys

# Add exude2.0 to path
exude2_path = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(exude2_path))

from shared.config import get_config
from shared.llm.llm_client import get_llm_client
from .agents import (
    CodeSecurityAgent,
    ExploitabilityGraderAgent,
    DependencyResolverAgent,
    FusionAgent
)

logger = logging.getLogger(__name__)


class UnifiedMAFWorkflow:
    """
    Unified MAF Workflow - Graph-based orchestration
    
    Workflow Graph:
    code_security_agent → exploitability_grader_agent → dependency_resolver_agent → fusion_agent
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize unified workflow"""
        self.config = config or get_config()
        self.llm_client = get_llm_client(self.config)
        
        # Initialize agents with guardrails-enabled LLM client
        self.code_security_agent = CodeSecurityAgent(llm_client=self.llm_client)
        self.exploitability_grader_agent = ExploitabilityGraderAgent(llm_client=self.llm_client)
        self.dependency_resolver_agent = DependencyResolverAgent(llm_client=self.llm_client)
        self.fusion_agent = FusionAgent(llm_client=self.llm_client)
        
        # Shared context
        self.shared_context = {}
        
        logger.info("UnifiedMAFWorkflow initialized")
    
    def run(
        self,
        codebase_path: str,
        requirements_path: Optional[str] = None,
        codebase_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run complete workflow
        
        Args:
            codebase_path: Path to codebase
            requirements_path: Optional requirements file
            codebase_id: Optional codebase ID
            
        Returns:
            Complete workflow results
        """
        logger.info(f"Starting unified workflow: {codebase_path}")
        
        # Initialize context
        self.shared_context = {
            "codebase_path": codebase_path,
            "requirements_path": requirements_path,
            "codebase_id": codebase_id
        }
        
        # Update all agents with context
        for agent in [
            self.code_security_agent,
            self.exploitability_grader_agent,
            self.dependency_resolver_agent,
            self.fusion_agent
        ]:
            agent.update_context(self.shared_context)
        
        results = {}
        
        # Step 1: Code Security Agent
        logger.info("Step 1: Code Security Analysis...")
        code_task = f"Analyze codebase at {codebase_path} for security vulnerabilities. Use parse_ast, analyze_data_flow, and detect_vulnerabilities tools."
        code_result = self.code_security_agent.execute(code_task, self.shared_context)
        results["code_security"] = code_result
        
        # Extract vulnerabilities
        vulnerabilities = []
        data_flows = []
        tool_results = code_result.get("tool_results", {})
        
        if "detect_vulnerabilities" in tool_results:
            vuln_result = tool_results["detect_vulnerabilities"]
            if vuln_result.get("status") == "success":
                vulnerabilities = vuln_result.get("vulnerabilities", [])
        
        if "analyze_data_flow" in tool_results:
            flow_result = tool_results["analyze_data_flow"]
            if flow_result.get("status") == "success":
                data_flows = flow_result.get("data_flows", [])
        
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
