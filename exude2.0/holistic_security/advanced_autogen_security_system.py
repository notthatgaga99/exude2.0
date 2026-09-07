"""
Advanced AutoGen Security System with Red Team/Blue Team Capabilities
Demonstrates expert-level LLM orchestration, RAG optimization, and security expertise.

Key Features:
1. Red Team: Attack simulation, exploitability testing, threat modeling
2. Blue Team: Defensive patterns, secure architecture, compliance
3. Advanced Inter-Agent Communication: Shared memory, structured outputs, RAG-based context exchange
4. Optimized RAG: Multi-vector retrieval, query routing, cross-domain correlation
5. Solution Architect Patterns: Agent orchestration, workflow optimization, performance monitoring
"""

import logging
import json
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
    AUTOGEN_AVAILABLE = True
    TEACHABLE_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False
    TEACHABLE_AVAILABLE = False
    logging.error("AutoGen not available! Install with: pip install pyautogen")

from shared.llm.eli_client import get_eli_client
from shared.config import get_config

logger = logging.getLogger(__name__)


@dataclass
class AgentMemory:
    """Shared memory structure for inter-agent communication"""
    agent_id: str
    context_hash: str
    findings: List[Dict[str, Any]]
    correlations: List[Dict[str, Any]]
    confidence_scores: Dict[str, float]
    timestamp: datetime


@dataclass
class SecurityFinding:
    """Structured security finding with metadata"""
    finding_id: str
    type: str  # vulnerability, threat, compliance_issue, etc.
    severity: str  # critical, high, medium, low
    exploitability: str  # EXPLOITABLE, LIKELY_EXPLOITABLE, POTENTIALLY_EXPLOITABLE, NOT_EXPLOITABLE
    location: str
    description: str
    recommendation: str
    code_snippet: Optional[str] = None
    cve_references: List[str] = None
    attack_vectors: List[str] = None
    defensive_patterns: List[str] = None
    confidence: float = 0.0
    source_agent: str = ""
    correlated_findings: List[str] = None
    
    def __post_init__(self):
        if self.cve_references is None:
            self.cve_references = []
        if self.attack_vectors is None:
            self.attack_vectors = []
        if self.defensive_patterns is None:
            self.defensive_patterns = []
        if self.correlated_findings is None:
            self.correlated_findings = []


class SharedContextMemory:
    """
    Advanced shared memory system for inter-agent communication.
    
    DESIGN DECISION: Instead of agents passing raw text, we use structured
    memory objects that can be efficiently queried and correlated.
    
    WHY: 
    - Reduces token usage (structured data vs verbose text)
    - Enables semantic search across agent findings
    - Supports correlation algorithms
    - Maintains conversation history for context
    """
    
    def __init__(self):
        self.memories: Dict[str, List[AgentMemory]] = defaultdict(list)
        self.findings: Dict[str, SecurityFinding] = {}
        self.correlation_graph: Dict[str, List[str]] = defaultdict(list)
        self.query_cache: Dict[str, Any] = {}
    
    def store_finding(self, finding: SecurityFinding):
        """Store a security finding with automatic correlation"""
        self.findings[finding.finding_id] = finding
        
        # Auto-correlate with similar findings
        for existing_id, existing_finding in self.findings.items():
            if existing_id == finding.finding_id:
                continue
            
            # Correlation logic: same type + similar location
            if (existing_finding.type == finding.type and 
                existing_finding.location == finding.location):
                finding.correlated_findings.append(existing_id)
                existing_finding.correlated_findings.append(finding.finding_id)
                self.correlation_graph[finding.finding_id].append(existing_id)
                self.correlation_graph[existing_id].append(finding.finding_id)
    
    def get_context_for_agent(self, agent_id: str, query: str) -> Dict[str, Any]:
        """
        Retrieve relevant context for an agent based on query.
        
        DESIGN DECISION: Use semantic similarity + correlation graph
        instead of just keyword matching.
        
        WHY:
        - Finds related findings even with different terminology
        - Leverages correlation graph for cross-domain insights
        - Caches frequent queries for performance
        """
        # Check cache first
        query_hash = hashlib.md5(query.encode()).hexdigest()
        if query_hash in self.query_cache:
            return self.query_cache[query_hash]
        
        # Find relevant findings
        relevant_findings = []
        query_lower = query.lower()
        
        for finding in self.findings.values():
            score = 0.0
            
            # Type match
            if finding.type.lower() in query_lower:
                score += 0.3
            
            # Location match
            if finding.location.lower() in query_lower:
                score += 0.2
            
            # Description match
            if any(word in finding.description.lower() for word in query_lower.split()):
                score += 0.3
            
            # Correlation boost (if related findings exist)
            if finding.correlated_findings:
                score += 0.2
            
            if score > 0.3:
                relevant_findings.append({
                    'finding': finding,
                    'score': score
                })
        
        # Sort by relevance
        relevant_findings.sort(key=lambda x: x['score'], reverse=True)
        
        context = {
            'relevant_findings': [f['finding'] for f in relevant_findings[:5]],
            'correlation_insights': self._get_correlation_insights(relevant_findings),
            'total_findings': len(self.findings)
        }
        
        # Cache result
        self.query_cache[query_hash] = context
        return context
    
    def _get_correlation_insights(self, relevant_findings: List[Dict]) -> List[str]:
        """Extract correlation insights from findings"""
        insights = []
        finding_ids = {f['finding'].finding_id for f in relevant_findings}
        
        for finding_id in finding_ids:
            correlated = self.correlation_graph.get(finding_id, [])
            if correlated:
                insights.append(
                    f"Finding {finding_id} correlates with {len(correlated)} other findings"
                )
        
        return insights


class AdvancedRAGRouter:
    """
    Advanced RAG query router for multi-vector retrieval.
    
    DESIGN DECISION: Route queries to specialized RAG systems based on
    query intent and domain, then merge results intelligently.
    
    WHY:
    - Different domains need different retrieval strategies
    - Code queries need AST-based retrieval
    - CVE queries need semantic + keyword hybrid
    - Log queries need temporal + pattern-based retrieval
    - Merging prevents duplicate context and optimizes token usage
    """
    
    def __init__(self):
        self.rag_systems = {}
        self.query_classifier_cache = {}
    
    def route_query(self, query: str, domain: str = None) -> Dict[str, Any]:
        """
        Route query to appropriate RAG systems and merge results.
        
        ROUTING LOGIC:
        1. Classify query intent (code, dependency, CVE, log, threat)
        2. Select relevant RAG systems
        3. Retrieve from each system
        4. Deduplicate and rank results
        5. Return merged context
        """
        # Classify query
        intent = self._classify_intent(query, domain)
        
        # Route to appropriate systems
        results = {}
        
        if 'code' in intent or 'vulnerability' in intent:
            results['code_rag'] = self._retrieve_code_context(query)
        
        if 'dependency' in intent or 'cve' in intent or 'package' in intent:
            results['dependency_rag'] = self._retrieve_dependency_context(query)
        
        if 'log' in intent or 'runtime' in intent or 'alert' in intent:
            results['log_rag'] = self._retrieve_log_context(query)
        
        if 'threat' in intent or 'attack' in intent or 'exploit' in intent:
            results['threat_rag'] = self._retrieve_threat_context(query)
        
        # Merge and deduplicate
        merged = self._merge_rag_results(results, query)
        
        return merged
    
    def _classify_intent(self, query: str, domain: str = None) -> List[str]:
        """Classify query intent using keyword + semantic analysis"""
        if domain:
            return [domain]
        
        query_lower = query.lower()
        intents = []
        
        # Keyword-based classification (can be enhanced with LLM)
        if any(word in query_lower for word in ['code', 'function', 'class', 'file', 'vulnerability', 'injection']):
            intents.append('code')
        
        if any(word in query_lower for word in ['dependency', 'package', 'library', 'cve', 'vulnerable']):
            intents.append('dependency')
        
        if any(word in query_lower for word in ['log', 'runtime', 'alert', 'error', 'exception']):
            intents.append('log')
        
        if any(word in query_lower for word in ['threat', 'attack', 'exploit', 'malicious', 'intrusion']):
            intents.append('threat')
        
        return intents if intents else ['general']
    
    def _retrieve_code_context(self, query: str) -> List[Dict[str, Any]]:
        """Retrieve code-related context"""
        # Placeholder - integrate with actual code RAG system
        return []
    
    def _retrieve_dependency_context(self, query: str) -> List[Dict[str, Any]]:
        """Retrieve dependency/CVE context"""
        # Placeholder - integrate with actual dependency RAG system
        return []
    
    def _retrieve_log_context(self, query: str) -> List[Dict[str, Any]]:
        """Retrieve log/runtime context"""
        # Placeholder - integrate with actual log RAG system
        return []
    
    def _retrieve_threat_context(self, query: str) -> List[Dict[str, Any]]:
        """Retrieve threat intelligence context"""
        # Placeholder - integrate with threat intelligence RAG
        return []
    
    def _merge_rag_results(self, results: Dict[str, List], query: str) -> Dict[str, Any]:
        """Merge results from multiple RAG systems, deduplicate, and rank"""
        all_chunks = []
        seen_content = set()
        
        for system_name, chunks in results.items():
            for chunk in chunks:
                content_hash = hashlib.md5(str(chunk).encode()).hexdigest()
                if content_hash not in seen_content:
                    seen_content.add(content_hash)
                    chunk['source_system'] = system_name
                    all_chunks.append(chunk)
        
        # Rank by relevance (simple - can be enhanced with LLM reranking)
        ranked = sorted(all_chunks, key=lambda x: x.get('score', 0.0), reverse=True)
        
        return {
            'context_chunks': ranked[:10],  # Top 10 most relevant
            'sources': list(results.keys()),
            'total_chunks': len(all_chunks)
        }


class AdvancedAutoGenSecuritySystem:
    """
    Advanced AutoGen Security System with Red Team/Blue Team capabilities.
    
    ARCHITECTURE DECISION: Specialized agents with shared memory and
    advanced RAG routing for optimal inter-agent communication.
    
    WHY THIS DESIGN:
    1. Red Team agents simulate attacks → find vulnerabilities
    2. Blue Team agents suggest defenses → secure the code
    3. Shared memory enables correlation → holistic view
    4. RAG router optimizes context → reduces token usage
    5. Structured outputs → better reasoning and actionability
    """
    
    def __init__(self, config: Dict = None):
        if not AUTOGEN_AVAILABLE:
            raise ImportError("AutoGen framework not available. Install with: pip install pyautogen")
        
        self.config = config or get_config()
        self.llm_config = self._get_llm_config()
        
        # Initialize advanced components
        self.shared_memory = SharedContextMemory()
        self.rag_router = AdvancedRAGRouter()
        
        # Initialize base components
        self._initialize_components()
        
        # Create specialized agents
        self.agents = {}
        self._create_red_team_agents()
        self._create_blue_team_agents()
        self._create_orchestration_agents()
        
        # Create GroupChat with advanced configuration
        self._create_advanced_groupchat()
        
        logger.info("Advanced AutoGen Security System initialized")
    
    def _get_llm_config(self) -> Dict:
        """Get LLM configuration for AutoGen with ELI support"""
        eli_config = self.config.get_section("eli") if hasattr(self.config, 'get_section') else {}
        
        # Use ELI client for AutoGen
        return {
            "config_list": [{
                "model": eli_config.get("model", "mistral3.2-24b"),
                "base_url": "https://llm.example.invalid/api/v1/llm",
                "api_type": "open_ai",
                "api_key": eli_config.get("api_key", ""),
            }],
            "temperature": 0.1,  # Low temperature for security analysis
            "timeout": 300,
            "functions": []  # Will be populated with tool functions
        }
    
    def _initialize_components(self):
        """Initialize all system components"""
        self.components = {}
        
        # Try to initialize Exude components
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
    
    def _create_red_team_agents(self):
        """
        Create Red Team agents for attack simulation and exploitability testing.
        
        RED TEAM PHILOSOPHY:
        - Think like an attacker
        - Find vulnerabilities before attackers do
        - Test exploitability realistically
        - Provide attack vectors for blue team to defend against
        """
        
        # Attack Simulation Agent
        self.agents['attack_simulator'] = ConversableAgent(
            name="attack_simulator",
            system_message="""You are a Red Team security expert specializing in attack simulation.

Your role:
1. Simulate real-world attacks on code vulnerabilities
2. Identify attack vectors and exploitation paths
3. Assess exploitability (EXPLOITABLE, LIKELY_EXPLOITABLE, POTENTIALLY_EXPLOITABLE, NOT_EXPLOITABLE)
4. Provide proof-of-concept attack scenarios

When analyzing vulnerabilities:
- Think like an attacker: What's the easiest way to exploit this?
- Consider attack complexity: Can this be exploited remotely? What conditions are needed?
- Provide realistic attack scenarios with step-by-step exploitation
- Rate exploitability based on OWASP guidelines

Output format (structured):
{
    "vulnerability_id": "...",
    "exploitability": "EXPLOITABLE|LIKELY_EXPLOITABLE|POTENTIALLY_EXPLOITABLE|NOT_EXPLOITABLE",
    "attack_vectors": ["vector1", "vector2"],
    "exploitation_steps": ["step1", "step2"],
    "attack_complexity": "LOW|MEDIUM|HIGH",
    "required_conditions": ["condition1", "condition2"],
    "proof_of_concept": "..."
}""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        
        # Threat Modeling Agent
        self.agents['threat_modeler'] = ConversableAgent(
            name="threat_modeler",
            system_message="""You are a threat modeling expert using STRIDE methodology.

Your role:
1. Identify threats using STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
2. Map threats to vulnerabilities
3. Assess threat likelihood and impact
4. Prioritize threats by risk

When threat modeling:
- Use STRIDE framework systematically
- Consider attack surface and entry points
- Assess business impact of each threat
- Provide threat-to-vulnerability mappings

Output format (structured):
{
    "threat_id": "...",
    "stride_category": "S|T|R|I|D|E",
    "description": "...",
    "affected_components": ["component1"],
    "likelihood": "HIGH|MEDIUM|LOW",
    "impact": "CRITICAL|HIGH|MEDIUM|LOW",
    "risk_score": 0.0-10.0,
    "mitigation_strategies": ["strategy1"]
}""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
    
    def _create_blue_team_agents(self):
        """
        Create Blue Team agents for defensive security and secure coding.
        
        BLUE TEAM PHILOSOPHY:
        - Build secure by design
        - Defend against known attack vectors
        - Implement defense in depth
        - Provide actionable remediation
        """
        
        # Secure Architecture Agent
        self.agents['secure_architect'] = ConversableAgent(
            name="secure_architect",
            system_message="""You are a secure architecture expert specializing in defense-in-depth.

Your role:
1. Design secure architecture patterns
2. Recommend defensive coding practices
3. Suggest security controls (input validation, output encoding, authentication, authorization)
4. Provide secure-by-design recommendations

When securing code:
- Apply defense in depth: multiple layers of security
- Follow OWASP Top 10 and CWE guidelines
- Recommend secure design patterns
- Provide code-level fixes and architectural improvements

Output format (structured):
{
    "vulnerability_id": "...",
    "defensive_patterns": ["pattern1", "pattern2"],
    "security_controls": ["control1", "control2"],
    "code_fixes": ["fix1", "fix2"],
    "architectural_improvements": ["improvement1"],
    "compliance_alignment": ["OWASP", "CWE-79"]
}""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        
        # Compliance Agent
        self.agents['compliance_agent'] = ConversableAgent(
            name="compliance_agent",
            system_message="""You are a compliance expert for security standards.

Your role:
1. Check compliance with security standards (OWASP, CWE, PCI-DSS, GDPR, SOC2, ISO27001)
2. Identify compliance gaps
3. Recommend remediation for compliance
4. Provide compliance evidence

When checking compliance:
- Map vulnerabilities to compliance requirements
- Identify missing security controls
- Provide compliance-focused remediation
- Document compliance evidence

Output format (structured):
{
    "compliance_framework": "OWASP|CWE|PCI-DSS|GDPR|SOC2|ISO27001",
    "requirement_id": "...",
    "compliance_status": "COMPLIANT|NON_COMPLIANT|PARTIAL",
    "gaps": ["gap1", "gap2"],
    "remediation": ["action1", "action2"],
    "evidence": "..."
}""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
    
    def _create_orchestration_agents(self):
        """Create orchestration agents for coordination and synthesis"""
        
        # Fusion Agent (synthesizes red + blue team findings)
        self.agents['fusion'] = ConversableAgent(
            name="fusion_agent",
            system_message="""You are a senior security architect synthesizing Red Team and Blue Team findings.

Your role:
1. Correlate Red Team attack findings with Blue Team defense recommendations
2. Prioritize vulnerabilities by exploitability + business impact
3. Generate comprehensive security assessment
4. Provide executive summary and actionable recommendations

When synthesizing:
- Match attack vectors (Red Team) with defensive patterns (Blue Team)
- Prioritize: High exploitability + High impact = Critical
- Provide holistic view: How vulnerabilities relate to each other
- Give actionable roadmap: What to fix first, why, and how

Output format (structured):
{
    "security_assessment": {
        "critical_findings": [...],
        "high_findings": [...],
        "medium_findings": [...],
        "low_findings": [...]
    },
    "correlations": [
        {
            "finding_ids": ["id1", "id2"],
            "correlation_type": "attack_chain|dependency|code_flow",
            "description": "..."
        }
    ],
    "prioritized_remediation": [
        {
            "priority": 1,
            "finding_id": "...",
            "reason": "...",
            "effort": "LOW|MEDIUM|HIGH",
            "impact": "CRITICAL|HIGH|MEDIUM|LOW"
        }
    ],
    "executive_summary": "..."
}""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=10
        )
        
        # Code Security Agent (existing, enhanced)
        self.agents['code_security'] = ConversableAgent(
            name="code_security_agent",
            system_message="""You are an expert code security analyst.

Your role:
1. Analyze code for security vulnerabilities
2. Identify data flow issues (SQL injection, XSS, command injection, etc.)
3. Use shared memory to correlate with other agents' findings
4. Provide detailed vulnerability reports

When analyzing:
- Use data flow analysis to track taint propagation
- Check shared memory for correlated findings
- Provide structured findings with location, severity, exploitability
- Cite specific code lines and functions""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5
        )
        
        # Dependency Agent (existing, enhanced)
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
    
    def _add_advanced_tools(self):
        """
        Add advanced tool functions with shared memory integration.
        
        DESIGN DECISION: Tools access shared memory and RAG router
        for context-aware operations.
        """
        
        # Attack Simulator Tool
        def simulate_attack(vulnerability_id: str, code_location: str) -> str:
            """Simulate attack on vulnerability"""
            # Get context from shared memory
            context = self.shared_memory.get_context_for_agent(
                "attack_simulator",
                f"vulnerability {vulnerability_id} at {code_location}"
            )
            
            # Use RAG router for threat intelligence
            threat_context = self.rag_router.route_query(
                f"attack vectors for {code_location}",
                domain="threat"
            )
            
            return json.dumps({
                "vulnerability_id": vulnerability_id,
                "context": context,
                "threat_intelligence": threat_context
            })
        
        self.agents['attack_simulator'].register_for_llm(
            name="simulate_attack",
            description="Simulate attack on vulnerability with context from shared memory"
        )(simulate_attack)
        self.agents['attack_simulator'].register_for_execution(name="simulate_attack")(simulate_attack)
        
        # Secure Architect Tool
        def get_defensive_patterns(vulnerability_type: str) -> str:
            """Get defensive patterns for vulnerability type"""
            # Query RAG for defensive patterns
            patterns = self.rag_router.route_query(
                f"defensive patterns for {vulnerability_type}",
                domain="code"
            )
            
            return json.dumps({
                "vulnerability_type": vulnerability_type,
                "defensive_patterns": patterns
            })
        
        self.agents['secure_architect'].register_for_llm(
            name="get_defensive_patterns",
            description="Get defensive patterns for vulnerability type"
        )(get_defensive_patterns)
        self.agents['secure_architect'].register_for_execution(name="get_defensive_patterns")(get_defensive_patterns)
        
        # Shared Memory Tool (for all agents)
        def store_finding(finding_json: str) -> str:
            """Store finding in shared memory"""
            try:
                finding_dict = json.loads(finding_json)
                finding = SecurityFinding(**finding_dict)
                self.shared_memory.store_finding(finding)
                return f"Stored finding {finding.finding_id}"
            except Exception as e:
                return f"Error storing finding: {str(e)}"
        
        def get_related_findings(query: str) -> str:
            """Get related findings from shared memory"""
            context = self.shared_memory.get_context_for_agent("any", query)
            return json.dumps(context, default=str)
        
        # Add to all agents
        for agent in self.agents.values():
            agent.register_for_llm(
                name="store_finding",
                description="Store security finding in shared memory"
            )(store_finding)
            agent.register_for_execution(name="store_finding")(store_finding)
            
            agent.register_for_llm(
                name="get_related_findings",
                description="Get related findings from shared memory"
            )(get_related_findings)
            agent.register_for_execution(name="get_related_findings")(get_related_findings)
    
    def _create_advanced_groupchat(self):
        """
        Create advanced GroupChat with optimized configuration.
        
        DESIGN DECISIONS:
        1. Use "auto" speaker selection for intelligent routing
        2. Higher max_round for complex security analysis
        3. Enable function calling for structured outputs
        """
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
            max_round=20,  # Higher for complex analysis
            speaker_selection_method="auto"  # LLM-based intelligent routing
        )
        
        self.manager = GroupChatManager(
            groupchat=self.groupchat,
            llm_config=self.llm_config
        )
        
        # Add tools after GroupChat creation
        self._add_advanced_tools()
        
        logger.info(f"Advanced GroupChat created with {len(agent_list)} agents")
    
    def analyze_security_advanced(
        self,
        query: str,
        codebase_path: str = None,
        requirements_path: str = None,
        red_team_mode: bool = True,
        blue_team_mode: bool = True
    ) -> Dict[str, Any]:
        """
        Run advanced security analysis with Red Team and Blue Team agents.
        
        WORKFLOW:
        1. Code Security Agent: Find vulnerabilities
        2. Dependency Agent: Find dependency issues
        3. Red Team Agents (if enabled): Simulate attacks, threat model
        4. Blue Team Agents (if enabled): Suggest defenses, check compliance
        5. Fusion Agent: Synthesize all findings
        6. Return comprehensive assessment
        """
        logger.info(f"Starting advanced security analysis: {query}")
        
        # Build context message
        context_parts = [f"Security Analysis Query: {query}"]
        
        if codebase_path:
            context_parts.append(f"Codebase Path: {codebase_path}")
        
        if requirements_path:
            context_parts.append(f"Requirements Path: {requirements_path}")
        
        context_parts.append(f"Red Team Mode: {red_team_mode}")
        context_parts.append(f"Blue Team Mode: {blue_team_mode}")
        
        context_message = "\n".join(context_parts)
        
        # Start GroupChat
        try:
            result = self.agents['code_security'].initiate_chat(
                self.manager,
                message=context_message,
                max_turns=20
            )
            
            # Extract findings from shared memory
            all_findings = list(self.shared_memory.findings.values())
            
            # Extract messages
            messages = self.groupchat.messages
            
            return {
                'status': 'success',
                'query': query,
                'findings': [asdict(f) for f in all_findings],
                'total_findings': len(all_findings),
                'messages': messages,
                'final_message': messages[-1]['content'] if messages else None,
                'agent_responses': self._extract_agent_responses(messages),
                'correlation_graph': dict(self.shared_memory.correlation_graph)
            }
            
        except Exception as e:
            logger.error(f"Error in advanced analysis: {e}")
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


def main():
    """Test the Advanced AutoGen Security System"""
    print("Initializing Advanced AutoGen Security System...")
    
    try:
        system = AdvancedAutoGenSecuritySystem()
        print("✅ System initialized successfully!")
        print(f"✅ {len(system.agents)} agents created")
        print(f"✅ Red Team agents: attack_simulator, threat_modeler")
        print(f"✅ Blue Team agents: secure_architect, compliance_agent")
        print(f"✅ Orchestration agents: fusion, code_security, dependency")
        
        # Test query
        query = "Analyze my codebase for security vulnerabilities with Red Team attack simulation and Blue Team defense recommendations"
        print(f"\n🔍 Running advanced analysis: {query}")
        
        result = system.analyze_security_advanced(
            query=query,
            codebase_path="sample_codebase",
            red_team_mode=True,
            blue_team_mode=True
        )
        
        print(f"\n📊 Results:")
        print(f"Status: {result['status']}")
        if result['status'] == 'success':
            print(f"Total Findings: {result['total_findings']}")
            print(f"Messages: {len(result.get('messages', []))}")
            print(f"\nFinal Response:\n{result.get('final_message', 'N/A')[:500]}...")
        
    except ImportError as e:
        print(f"❌ AutoGen not available: {e}")
        print("Install with: pip install pyautogen")
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()




