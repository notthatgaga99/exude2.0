"""
Specialized Security Agents for Exude2.0 MAF

This module implements specialized agents using Microsoft Agent Framework patterns.
Integrated into main exude2.0 codebase.
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
import sys

# Add parent directory to path
exude2_path = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(exude2_path))

# Use shared components from exude2.0
from shared.llm.llm_client import get_llm_client, LLMClient
from shared.config import get_config
from .tools import (
    ASTParserTool,
    DataFlowAnalyzerTool,
    VulnerabilityDetectorTool,
    ExploitabilityGraderTool,
    DependencyResolverTool
)

logger = logging.getLogger(__name__)


class BaseAgent:
    """Base agent class with common functionality"""
    
    def __init__(self, name: str, system_prompt: str, tools: List, llm_client: LLMClient = None, 
                 neo4j_context: Any = None, milvus_context: Any = None):
        self.name = name
        self.system_prompt = system_prompt
        self.tools = {tool.name: tool for tool in tools}
        self.llm_client = llm_client or get_llm_client(get_config())
        self.conversation_history = []
        self.shared_context = {}
        
        # Context providers (reuse from exude2.0)
        self.neo4j_context = neo4j_context
        self.milvus_context = milvus_context
    
    def execute(self, task: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Execute a task using tools and LLM reasoning"""
        logger.info(f"Agent {self.name} executing task: {task}")
        
        # Update shared context
        if context:
            self.shared_context.update(context)
        
        # Build prompt with available tools
        tools_description = "\n".join([
            f"- {name}: {tool.description}" 
            for name, tool in self.tools.items()
        ])
        
        prompt = f"""{self.system_prompt}

Available Tools:
{tools_description}

Task: {task}

Context: {self.shared_context}

Analyze the task and use the appropriate tools. Provide a structured response."""
        
        # Use LLM client (with guardrails enabled)
        response = self.llm_client.generate_text(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.1
        )
        
        # Execute tools based on task requirements
        results = {}
        for tool_name, tool in self.tools.items():
            # Simple heuristic: if tool name in task, use it
            if tool_name.lower() in task.lower() or tool_name.lower() in response.lower():
                try:
                    # Extract parameters from context
                    if context and tool_name in context:
                        tool_result = tool(**context[tool_name])
                    elif "codebase_path" in self.shared_context:
                        # Use codebase_path if available
                        tool_result = tool(self.shared_context.get("codebase_path"))
                    else:
                        tool_result = {"status": "skipped", "reason": "No parameters provided"}
                    
                    results[tool_name] = tool_result
                except Exception as e:
                    logger.warning(f"Tool {tool_name} failed: {e}")
                    results[tool_name] = {"status": "error", "error": str(e)}
        
        return {
            "agent": self.name,
            "task": task,
            "reasoning": response,
            "tool_results": results,
            "status": "success"
        }
    
    def update_context(self, context: Dict[str, Any]):
        """Update shared context"""
        self.shared_context.update(context)


class CodeSecurityAgent(BaseAgent):
    """Code Security Agent - Analyzes code for security vulnerabilities"""
    
    def __init__(self, llm_client: LLMClient = None):
        tools = [
            ASTParserTool(),
            DataFlowAnalyzerTool(),
            VulnerabilityDetectorTool()
        ]
        
        system_prompt = """You are a Code Security Agent specializing in:
- AST parsing and code structure analysis
- Data flow analysis for security vulnerabilities
- Vulnerability detection (SQL injection, code injection, command injection, path traversal, hardcoded secrets)

Your role is to analyze code and identify security vulnerabilities.
Use the available tools to perform comprehensive security analysis."""
        
        super().__init__(
            name="code_security_agent",
            system_prompt=system_prompt,
            tools=tools,
            llm_client=llm_client
        )


class ExploitabilityGraderAgent(BaseAgent):
    """Exploitability Grader Agent - Grades vulnerabilities and reduces false positives"""
    
    def __init__(self, llm_client: LLMClient = None):
        tools = [
            ExploitabilityGraderTool()
        ]
        
        system_prompt = """You are an Exploitability Grader Agent specializing in:
- Grading vulnerability exploitability (EXPLOITABLE, LIKELY_EXPLOITABLE, POTENTIALLY_EXPLOITABLE)
- Analyzing context around vulnerabilities
- Reducing false positives
- Providing realistic risk assessment

Your role is to grade vulnerabilities and reduce false positives.
Only report vulnerabilities that are actually exploitable."""
        
        super().__init__(
            name="exploitability_grader_agent",
            system_prompt=system_prompt,
            tools=tools,
            llm_client=llm_client
        )


class DependencyResolverAgent(BaseAgent):
    """Dependency Resolver Agent - Resolves dependency conflicts and analyzes CVEs"""
    
    def __init__(self, llm_client: LLMClient = None):
        tools = [
            DependencyResolverTool()
        ]
        
        system_prompt = """You are a Dependency Resolver Agent specializing in:
- Resolving dependency conflicts
- Analyzing CVEs in dependencies
- Creating component-level wrappers
- Finding pragmatic solutions to dependency issues

Your role is to resolve dependency conflicts and security issues.
Use component-level solutions when package-level fails."""
        
        super().__init__(
            name="dependency_resolver_agent",
            system_prompt=system_prompt,
            tools=tools,
            llm_client=llm_client
        )


class FusionAgent(BaseAgent):
    """Fusion Agent - Synthesizes findings from all agents"""
    
    def __init__(self, llm_client: LLMClient = None):
        # Fusion agent doesn't need tools, it synthesizes results
        tools = []
        
        system_prompt = """You are a Fusion Agent specializing in:
- Synthesizing findings from multiple security agents
- Generating comprehensive security reports
- Prioritizing vulnerabilities
- Providing actionable recommendations

Your role is to synthesize all findings into a comprehensive security report."""
        
        super().__init__(
            name="fusion_agent",
            system_prompt=system_prompt,
            tools=tools,
            llm_client=llm_client
        )
    
    def synthesize(self, all_findings: Dict[str, Any]) -> Dict[str, Any]:
        """Synthesize findings from all agents"""
        logger.info("Fusion agent synthesizing findings...")
        
        prompt = f"""Synthesize the following security analysis findings into a comprehensive report:

Findings:
{all_findings}

Provide:
1. Executive summary
2. Critical vulnerabilities (EXPLOITABLE)
3. High-risk vulnerabilities (LIKELY_EXPLOITABLE)
4. Medium-risk vulnerabilities (POTENTIALLY_EXPLOITABLE)
5. Dependency issues
6. Recommendations
7. Priority actions"""
        
        report = self.llm_client.generate_text(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.1
        )
        
        return {
            "status": "success",
            "report": report,
            "findings_summary": all_findings
        }
