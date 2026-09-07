"""
Enhanced AutoGen Security System with Advanced Features
- Teachable agents with memory
- Code execution capabilities
- Streaming responses
- Advanced agent specialization
- Better inter-agent communication
"""

import logging
import json
import time
from typing import Dict, Any, List, Optional, Callable
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
from collections import defaultdict
import hashlib

# AutoGen imports
try:
    from autogen import ConversableAgent, GroupChat, GroupChatManager
    from autogen.agentchat.contrib.capabilities.teachable_agent import TeachableAgent
    from autogen.code_utils import extract_code
    AUTOGEN_AVAILABLE = True
    TEACHABLE_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False
    TEACHABLE_AVAILABLE = False
    logging.error("AutoGen not available! Install with: pip install pyautogen")

from shared.llm.eli_client import get_eli_client
from shared.config import get_config
from holistic_security.advanced_autogen_security_system import (
    SharedContextMemory,
    SecurityFinding,
    AdvancedRAGRouter
)

logger = logging.getLogger(__name__)


@dataclass
class AgentMetrics:
    """Metrics for agent performance"""
    agent_name: str
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    avg_response_time: float = 0.0
    total_tokens_used: int = 0
    findings_generated: int = 0
    correlations_made: int = 0
    
    def calculate_success_rate(self) -> float:
        """Calculate success rate"""
        if self.total_calls == 0:
            return 0.0
        return self.successful_calls / self.total_calls


class EnhancedAutoGenSecuritySystem:
    """
    Enhanced AutoGen Security System with advanced features.
    
    NEW FEATURES:
    1. Teachable agents with persistent memory
    2. Code execution for testing fixes
    3. Streaming responses for real-time feedback
    4. Advanced metrics tracking
    5. Better agent specialization
    6. Enhanced tool integration
    """
    
    def __init__(self, config: Dict = None, enable_code_execution: bool = False):
        if not AUTOGEN_AVAILABLE:
            raise ImportError("AutoGen framework not available. Install with: pip install pyautogen")
        
        self.config = config or get_config()
        self.llm_config = self._get_llm_config()
        self.enable_code_execution = enable_code_execution
        
        # Initialize components
        self.shared_memory = SharedContextMemory()
        self.rag_router = AdvancedRAGRouter()
        self.agent_metrics: Dict[str, AgentMetrics] = {}
        
        # Initialize base components
        self._initialize_components()
        
        # Create enhanced agents
        self.agents = {}
        self._create_enhanced_red_team_agents()
        self._create_enhanced_blue_team_agents()
        self._create_enhanced_orchestration_agents()
        
        # Create GroupChat
        self._create_enhanced_groupchat()
        
        logger.info("Enhanced AutoGen Security System initialized")
    
    def _get_llm_config(self) -> Dict:
        """Get LLM configuration with streaming support"""
        eli_config = self.config.get_section("eli") if hasattr(self.config, 'get_section') else {}
        
        return {
            "config_list": [{
                "model": eli_config.get("model", "mistral3.2-24b"),
                "base_url": "https://llm.example.invalid/api/v1/llm",
                "api_type": "open_ai",
                "api_key": eli_config.get("api_key", ""),
            }],
            "temperature": 0.1,
            "timeout": 300,
            "stream": False,  # Can be enabled for streaming
        }
    
    def _initialize_components(self):
        """Initialize all system components"""
        self.components = {}
        
        try:
            from exude.ast_parser.ast_parser import ASTParser
            self.components['exude_ast'] = ASTParser()
        except Exception as e:
            logger.warning(f"Exude AST Parser not available: {e}")
            self.components['exude_ast'] = None
        
        try:
            from exude.dependency_resolver.dependency_resolver import DependencyResolver
            cve_db_path = Path(__file__).parent.parent.parent / "sample_design" / "CVE_table.json"
            self.components['exude_dependency'] = DependencyResolver(
                cve_db_path=str(cve_db_path) if cve_db_path.exists() else None
            )
        except Exception as e:
            logger.warning(f"Exude Dependency Resolver not available: {e}")
            self.components['exude_dependency'] = None
    
    def _create_enhanced_red_team_agents(self):
        """Create enhanced Red Team agents with teachable capabilities"""
        
        # Attack Simulator with teachable memory
        if TEACHABLE_AVAILABLE:
            self.agents['attack_simulator'] = TeachableAgent(
                name="attack_simulator",
                system_message="""You are an expert Red Team security analyst specializing in attack simulation.

Your capabilities:
1. Simulate real-world attacks on vulnerabilities
2. Learn from previous attack patterns (you have memory)
3. Test exploitability with realistic scenarios
4. Provide proof-of-concept attack code

When analyzing vulnerabilities:
- Use your memory to recall similar attack patterns
- Think like an attacker: What's the easiest exploit path?
- Consider attack complexity and required conditions
- Provide step-by-step exploitation scenarios

Output structured JSON with:
{
    "vulnerability_id": "...",
    "exploitability": "EXPLOITABLE|LIKELY_EXPLOITABLE|POTENTIALLY_EXPLOITABLE|NOT_EXPLOITABLE",
    "attack_vectors": ["vector1", "vector2"],
    "exploitation_steps": ["step1", "step2"],
    "attack_complexity": "LOW|MEDIUM|HIGH",
    "proof_of_concept": "..."
}""",
                llm_config=self.llm_config,
                human_input_mode="NEVER",
                max_consecutive_auto_reply=5
            )
        else:
            # Fallback to regular agent
            from autogen import ConversableAgent
            self.agents['attack_simulator'] = ConversableAgent(
                name="attack_simulator",
                system_message="""You are an expert Red Team security analyst specializing in attack simulation.""",
                llm_config=self.llm_config,
                human_input_mode="NEVER",
                max_consecutive_auto_reply=5
            )
        
        # Initialize metrics
        self.agent_metrics['attack_simulator'] = AgentMetrics(agent_name="attack_simulator")
        
        # Threat Modeler
        self.agents['threat_modeler'] = ConversableAgent(
            name="threat_modeler",
            system_message="""You are a threat modeling expert using STRIDE methodology.

Your role:
1. Identify threats using STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
2. Map threats to vulnerabilities
3. Assess threat likelihood and impact
4. Learn from previous threat models (correlate with similar systems)

Output structured JSON with threat analysis.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        self.agent_metrics['threat_modeler'] = AgentMetrics(agent_name="threat_modeler")
    
    def _create_enhanced_blue_team_agents(self):
        """Create enhanced Blue Team agents with code execution"""
        
        # Secure Architect with code execution capability
        code_execution_config = None
        if self.enable_code_execution:
            code_execution_config = {
                "work_dir": "temp_code_execution",
                "use_docker": False,  # Set to True for safer execution
            }
        
        self.agents['secure_architect'] = ConversableAgent(
            name="secure_architect",
            system_message="""You are a secure architecture expert specializing in defense-in-depth.

Your capabilities:
1. Design secure architecture patterns
2. Generate secure code fixes
3. Test fixes with code execution (if enabled)
4. Suggest security controls

When securing code:
- Apply defense in depth
- Follow OWASP Top 10 and CWE guidelines
- Provide executable code fixes
- Test your fixes if code execution is enabled

Output structured JSON with defensive patterns and code fixes.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=code_execution_config
        )
        self.agent_metrics['secure_architect'] = AgentMetrics(agent_name="secure_architect")
        
        # Compliance Agent
        self.agents['compliance_agent'] = ConversableAgent(
            name="compliance_agent",
            system_message="""You are a compliance expert for security standards.

Your role:
1. Check compliance with OWASP, CWE, PCI-DSS, GDPR, SOC2, ISO27001
2. Identify compliance gaps
3. Recommend remediation
4. Track compliance over time

Output structured JSON with compliance analysis.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        self.agent_metrics['compliance_agent'] = AgentMetrics(agent_name="compliance_agent")
    
    def _create_enhanced_orchestration_agents(self):
        """Create enhanced orchestration agents"""
        
        # Code Security Agent
        self.agents['code_security'] = ConversableAgent(
            name="code_security_agent",
            system_message="""You are an expert code security analyst.

Your role:
1. Analyze code for security vulnerabilities
2. Identify data flow issues
3. Use shared memory for correlation
4. Provide detailed vulnerability reports

Output structured findings with location, severity, and exploitability.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        self.agent_metrics['code_security'] = AgentMetrics(agent_name="code_security")
        
        # Dependency Agent
        self.agents['dependency'] = ConversableAgent(
            name="dependency_agent",
            system_message="""You are an expert in dependency security.

Your role:
1. Analyze dependencies for CVEs
2. Find upgrade paths
3. Correlate dependency vulnerabilities with code usage
4. Provide dependency security recommendations""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        self.agent_metrics['dependency'] = AgentMetrics(agent_name="dependency")
        
        # Enhanced Fusion Agent
        self.agents['fusion'] = ConversableAgent(
            name="fusion_agent",
            system_message="""You are a senior security architect synthesizing all findings.

Your role:
1. Correlate Red Team and Blue Team findings
2. Prioritize by exploitability + business impact
3. Generate comprehensive security assessment
4. Provide executive summary and actionable roadmap

Use metrics and correlations to make informed decisions.

Output structured assessment with prioritized remediation.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=10
        )
        self.agent_metrics['fusion'] = AgentMetrics(agent_name="fusion")
    
    def _add_enhanced_tools(self):
        """Add enhanced tool functions with metrics tracking"""
        
        def simulate_attack_with_metrics(vulnerability_id: str, code_location: str) -> str:
            """Simulate attack with metrics tracking"""
            start_time = time.time()
            self.agent_metrics['attack_simulator'].total_calls += 1
            
            try:
                context = self.shared_memory.get_context_for_agent(
                    "attack_simulator",
                    f"vulnerability {vulnerability_id} at {code_location}"
                )
                
                response_time = time.time() - start_time
                self.agent_metrics['attack_simulator'].successful_calls += 1
                self.agent_metrics['attack_simulator'].avg_response_time = (
                    (self.agent_metrics['attack_simulator'].avg_response_time * 
                     (self.agent_metrics['attack_simulator'].successful_calls - 1) + 
                     response_time) / self.agent_metrics['attack_simulator'].successful_calls
                )
                
                return json.dumps({
                    "vulnerability_id": vulnerability_id,
                    "context": context,
                    "status": "success"
                })
            except Exception as e:
                self.agent_metrics['attack_simulator'].failed_calls += 1
                return json.dumps({"error": str(e), "status": "failed"})
        
        # Register tools for all agents
        for agent_name, agent in self.agents.items():
            if agent_name == 'attack_simulator':
                agent.register_for_llm(
                    name="simulate_attack",
                    description="Simulate attack on vulnerability with metrics"
                )(simulate_attack_with_metrics)
                agent.register_for_execution(name="simulate_attack")(simulate_attack_with_metrics)
            
            # Shared memory tools
            def store_finding(finding_json: str) -> str:
                try:
                    finding_dict = json.loads(finding_json)
                    finding = SecurityFinding(**finding_dict)
                    self.shared_memory.store_finding(finding)
                    self.agent_metrics[agent_name].findings_generated += 1
                    return f"Stored finding {finding.finding_id}"
                except Exception as e:
                    return f"Error: {str(e)}"
            
            def get_related_findings(query: str) -> str:
                context = self.shared_memory.get_context_for_agent(agent_name, query)
                self.agent_metrics[agent_name].correlations_made += len(context.get('correlation_insights', []))
                return json.dumps(context, default=str)
            
            agent.register_for_llm(name="store_finding", description="Store finding")(store_finding)
            agent.register_for_execution(name="store_finding")(store_finding)
            agent.register_for_llm(name="get_related_findings", description="Get related findings")(get_related_findings)
            agent.register_for_execution(name="get_related_findings")(get_related_findings)
    
    def _create_enhanced_groupchat(self):
        """Create enhanced GroupChat with metrics"""
        agent_list = [
            self.agents['code_security'],
            self.agents['dependency'],
            self.agents['attack_simulator'],
            self.agents['threat_modeler'],
            self.agents['secure_architect'],
            self.agents['compliance_agent'],
            self.agents['fusion']
        ]
        
        self.groupchat = GroupChat(
            agents=agent_list,
            messages=[],
            max_round=25,  # Increased for complex analysis
            speaker_selection_method="auto"
        )
        
        self.manager = GroupChatManager(
            groupchat=self.groupchat,
            llm_config=self.llm_config
        )
        
        # Add tools after GroupChat creation
        self._add_enhanced_tools()
        
        logger.info(f"Enhanced GroupChat created with {len(agent_list)} agents")
    
    def analyze_security_enhanced(
        self,
        query: str,
        codebase_path: str = None,
        requirements_path: str = None,
        red_team_mode: bool = True,
        blue_team_mode: bool = True
    ) -> Dict[str, Any]:
        """Run enhanced security analysis with metrics"""
        start_time = time.time()
        logger.info(f"Starting enhanced security analysis: {query}")
        
        # Build context
        context_parts = [f"Security Analysis Query: {query}"]
        if codebase_path:
            context_parts.append(f"Codebase Path: {codebase_path}")
        if requirements_path:
            context_parts.append(f"Requirements Path: {requirements_path}")
        context_parts.append(f"Red Team Mode: {red_team_mode}")
        context_parts.append(f"Blue Team Mode: {blue_team_mode}")
        
        context_message = "\n".join(context_parts)
        
        try:
            result = self.agents['code_security'].initiate_chat(
                self.manager,
                message=context_message,
                max_turns=25
            )
            
            # Extract findings
            all_findings = list(self.shared_memory.findings.values())
            messages = self.groupchat.messages
            
            total_time = time.time() - start_time
            
            return {
                'status': 'success',
                'query': query,
                'findings': [asdict(f) for f in all_findings],
                'total_findings': len(all_findings),
                'messages': messages,
                'final_message': messages[-1]['content'] if messages else None,
                'agent_responses': self._extract_agent_responses(messages),
                'correlation_graph': dict(self.shared_memory.correlation_graph),
                'metrics': {
                    'total_time': total_time,
                    'agent_metrics': {name: asdict(metrics) for name, metrics in self.agent_metrics.items()},
                    'total_messages': len(messages),
                    'findings_per_agent': {name: metrics.findings_generated for name, metrics in self.agent_metrics.items()}
                }
            }
            
        except Exception as e:
            logger.error(f"Error in enhanced analysis: {e}")
            import traceback
            traceback.print_exc()
            return {
                'status': 'error',
                'error': str(e),
                'query': query
            }
    
    def _extract_agent_responses(self, messages: List[Dict]) -> Dict[str, List[str]]:
        """Extract responses by agent"""
        agent_responses = {agent_name: [] for agent_name in self.agents.keys()}
        
        for message in messages:
            if 'name' in message and message['name'] in agent_responses:
                agent_responses[message['name']].append(message.get('content', ''))
        
        return agent_responses
    
    def get_metrics_summary(self) -> Dict[str, Any]:
        """Get comprehensive metrics summary"""
        return {
            'agent_metrics': {name: asdict(metrics) for name, metrics in self.agent_metrics.items()},
            'shared_memory': {
                'total_findings': len(self.shared_memory.findings),
                'correlations': len(self.shared_memory.correlation_graph)
            },
            'system_health': {
                'agents_active': len(self.agents),
                'components_available': sum(1 for v in self.components.values() if v is not None)
            }
        }




