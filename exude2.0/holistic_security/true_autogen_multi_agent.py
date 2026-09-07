"""
True AutoGen Multi-Agent System
Uses actual AutoGen framework (ConversableAgent, GroupChat, GroupChatManager)
Integrates: Exude, Phantom, Log Analysis, Code Security
"""

import logging
from typing import Dict, Any, List, Optional
from pathlib import Path
import pandas as pd

# AutoGen imports
try:
    from autogen import ConversableAgent, GroupChat, GroupChatManager
    AUTOGEN_AVAILABLE = True
    try:
        from autogen.agentchat.contrib.capabilities.teachable_agent import TeachableAgent
        TEACHABLE_AVAILABLE = True
    except ImportError:
        TEACHABLE_AVAILABLE = False
except ImportError:
    AUTOGEN_AVAILABLE = False
    TEACHABLE_AVAILABLE = False
    logging.error("AutoGen not available! Install with: pip install pyautogen")

from shared.llm.llm_client import get_llm_client
from shared.config import get_config

logger = logging.getLogger(__name__)


class TrueAutoGenSecuritySystem:
    """
    True AutoGen multi-agent system integrating:
    - Exude (AST + Dependencies)
    - Phantom (False-positive reduction)
    - Log Analysis
    - Code Security
    """
    
    def __init__(self, config: Dict = None):
        """Initialize True AutoGen system"""
        if not AUTOGEN_AVAILABLE:
            raise ImportError("AutoGen framework not available. Install with: pip install pyautogen")
        
        self.config = config or get_config()
        self.llm_config = self._get_llm_config()
        
        # Initialize components
        self._initialize_components()
        
        # Create AutoGen agents
        self.agents = {}
        self._create_agents()
        
        # Create GroupChat
        self.groupchat = None
        self.manager = None
        self._create_groupchat()
        
        logger.info("True AutoGen Security System initialized")
    
    def _get_llm_config(self) -> Dict:
        """Get LLM configuration for AutoGen with ELI API support"""
        eli_config = self.config.get_section("eli") if hasattr(self.config, 'get_section') else {}
        
        # Use ELI API for AutoGen (consistent with other AutoGen systems)
        return {
            "config_list": [{
                "model": eli_config.get("model", "mistral3.2-24b"),
                "base_url": "https://llm.example.invalid/api/v1/llm",
                "api_type": "open_ai",  # AutoGen uses OpenAI-compatible API
                "api_key": eli_config.get("api_key", ""),
            }],
            "temperature": eli_config.get("temperature", 0.1),  # Low temperature for security analysis
            "timeout": eli_config.get("timeout", 300),
        }
    
    def _initialize_components(self):
        """Initialize all system components"""
        self.components = {}
        
        # Exude AST Parser
        try:
            from exude.ast_parser.ast_parser import ASTParser
            self.components['exude_ast'] = ASTParser()
            logger.info("Exude AST Parser initialized")
        except Exception as e:
            logger.warning(f"Exude AST Parser not available: {e}")
            self.components['exude_ast'] = None
        
        # Exude Dependency Resolver
        try:
            from exude.dependency_resolver.dependency_resolver import DependencyResolver
            cve_db_path = Path(__file__).parent.parent.parent / "sample_design" / "CVE_table.json"
            self.components['exude_dependency'] = DependencyResolver(cve_db_path=str(cve_db_path) if cve_db_path.exists() else None)
            logger.info("Exude Dependency Resolver initialized")
        except Exception as e:
            logger.warning(f"Exude Dependency Resolver not available: {e}")
            self.components['exude_dependency'] = None
        
        # Exude RAG System
        try:
            from exude.rag.rag_system import RAGSystem
            self.components['exude_rag'] = RAGSystem()
            logger.info("Exude RAG System initialized")
        except Exception as e:
            logger.warning(f"Exude RAG System not available: {e}")
            self.components['exude_rag'] = None
        
        # Phantom System
        try:
            from phantom.ml.trainer import ModelTrainer, predict_alert
            from phantom.ml.explainer import SHAPExplainer, explain_prediction
            from phantom.rag.rag_system import PhantomRAGSystem
            self.components['phantom'] = {
                'trainer': ModelTrainer(),
                'explainer': SHAPExplainer(),
                'rag': PhantomRAGSystem() if PhantomRAGSystem else None
            }
            logger.info("Phantom System initialized")
        except Exception as e:
            logger.warning(f"Phantom System not available: {e}")
            self.components['phantom'] = None
        
        # Data Flow Analyzer
        try:
            from holistic_security.data_flow_analyzer import DataFlowAnalyzer
            self.components['data_flow'] = DataFlowAnalyzer()
            logger.info("Data Flow Analyzer initialized")
        except Exception as e:
            logger.warning(f"Data Flow Analyzer not available: {e}")
            self.components['data_flow'] = None
        
        # Log RAG System
        try:
            from holistic_security.log_rag_system import LogRAGSystem
            self.components['log_rag'] = LogRAGSystem()
            logger.info("Log RAG System initialized")
        except Exception as e:
            logger.warning(f"Log RAG System not available: {e}")
            self.components['log_rag'] = None
    
    def _create_agents(self):
        """Create AutoGen ConversableAgents"""
        
        # Code Security Agent (uses Data Flow Analyzer)
        self.agents['code_security'] = ConversableAgent(
            name="code_security_agent",
            system_message="""You are an expert security analyst specializing in code security analysis.
You have access to:
- Data Flow Analyzer: Tracks taint from sources (user input) to sinks (dangerous functions)
- AST-based vulnerability detection
- Security pattern recognition

Your responsibilities:
1. Analyze code for security vulnerabilities
2. Identify data flow issues (SQL injection, XSS, command injection, etc.)
3. Assess severity and exploitability
4. Provide actionable recommendations

When analyzing code, use the Data Flow Analyzer to track taint propagation.
Report vulnerabilities with: type, severity, location, and fix recommendations.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=False
        )
        
        # Exude AST Agent (uses Exude AST Parser)
        self.agents['exude_ast'] = ConversableAgent(
            name="exude_ast_agent",
            system_message="""You are an expert in code structure analysis using AST (Abstract Syntax Tree).
You have access to:
- Exude AST Parser: Parses code into AST representation (modules, functions, classes, libraries)
- Complete code structure mapping
- Neo4j graph database for code relationships

Your responsibilities:
1. Parse codebase into AST representation
2. Map code structure (modules, functions, classes, libraries)
3. Identify code relationships and dependencies
4. Provide code structure insights

When analyzing code, use the Exude AST Parser to create complete AST representation.
Report: modules found, functions, classes, libraries, and their relationships.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=False
        )
        
        # Exude Dependency Agent (uses Dependency Resolver)
        self.agents['exude_dependency'] = ConversableAgent(
            name="exude_dependency_agent",
            system_message="""You are an expert in dependency analysis and CVE management.
You have access to:
- Exude Dependency Resolver: Analyzes dependencies, finds CVEs, suggests upgrade paths
- CVE database with vulnerability information
- PyPI client for dependency information

Your responsibilities:
1. Analyze dependencies for vulnerabilities (CVEs)
2. Find upgrade paths for vulnerable packages
3. Resolve dependency conflicts
4. Provide dependency recommendations

When analyzing dependencies, use the Exude Dependency Resolver to:
- Check for CVEs in dependencies
- Find compatible upgrade versions
- Resolve conflicts
- Suggest fixes

Report: vulnerable packages, CVE details, upgrade paths, and recommendations.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=False
        )
        
        # Phantom Alert Agent (uses Phantom system)
        self.agents['phantom_alert'] = ConversableAgent(
            name="phantom_alert_agent",
            system_message="""You are an expert in false-positive reduction and alert analysis.
You have access to:
- Phantom System: XGBoost model for false-positive prediction
- SHAP explanations for model decisions
- LLM interpretation of SHAP values
- Alert RAG system for context

Your responsibilities:
1. Analyze security alerts for false positives
2. Use XGBoost model to predict false-positive probability
3. Provide SHAP explanations for predictions
4. Interpret results in plain language

When analyzing alerts, use the Phantom system to:
- Predict false-positive probability
- Get SHAP feature contributions
- Understand why an alert is classified as false positive
- Provide explainable AI insights

Report: prediction (false positive/real threat), probability, SHAP explanation, and plain-language interpretation.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=False
        )
        
        # Log Analyst Agent (uses Log RAG System)
        self.agents['log_analyst'] = ConversableAgent(
            name="log_analyst_agent",
            system_message="""You are an expert in log analysis and security monitoring.
You have access to:
- Log RAG System: Retrieves relevant log patterns and actual log data
- Log prioritization engine
- Security pattern detection

Your responsibilities:
1. Analyze logs for security threats
2. Identify patterns (brute force, injection, IDOR, etc.)
3. Prioritize logs by security relevance
4. Correlate logs with code vulnerabilities

When analyzing logs, use the Log RAG System to:
- Retrieve relevant security patterns
- Get actual log entries
- Understand log context
- Correlate with code analysis

Report: security findings, patterns detected, prioritized logs, and correlations with code.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=5,
            code_execution_config=False
        )
        
        # Fusion Agent (synthesizes all findings)
        self.agents['fusion'] = ConversableAgent(
            name="fusion_agent",
            system_message="""You are a senior security architect who synthesizes findings from all agents.
You receive findings from:
- Code Security Agent: Code vulnerabilities
- Exude AST Agent: Code structure
- Exude Dependency Agent: Dependency vulnerabilities
- Phantom Alert Agent: Alert analysis
- Log Analyst Agent: Log security findings

Your responsibilities:
1. Synthesize all findings into comprehensive security assessment
2. Correlate findings across systems (code → dependencies → alerts → logs)
3. Prioritize based on exploitability and business impact
4. Generate executive summary and recommendations

When synthesizing:
- Look for correlations (e.g., CVE in dependency + code using that dependency + alerts)
- Assess overall risk
- Prioritize by exploitability and impact
- Provide actionable recommendations

Report: comprehensive security assessment, correlations, prioritized findings, and recommendations.""",
            llm_config=self.llm_config,
            human_input_mode="NEVER",
            max_consecutive_auto_reply=10,
            code_execution_config=False
        )
        
        # Add tool functions to agents
        self._add_tools_to_agents()
    
    def _add_tools_to_agents(self):
        """Add tool functions to agents"""
        
        # Code Security Agent tools
        def analyze_code_flow(codebase_path: str) -> str:
            """Analyze codebase for data flow vulnerabilities"""
            if not self.components.get('data_flow'):
                return "Data Flow Analyzer not available"
            try:
                result = self.components['data_flow'].analyze_codebase(codebase_path)
                vulnerable_paths = result.get('vulnerable_paths', [])
                return f"Found {len(vulnerable_paths)} vulnerable data flow paths"
            except Exception as e:
                return f"Error: {str(e)}"
        
        self.agents['code_security'].register_for_llm(name="analyze_code_flow", description="Analyze codebase for data flow vulnerabilities")(analyze_code_flow)
        self.agents['code_security'].register_for_execution(name="analyze_code_flow")(analyze_code_flow)
        
        # Exude AST Agent tools
        def parse_ast(codebase_path: str) -> str:
            """Parse codebase into AST representation"""
            if not self.components.get('exude_ast'):
                return "Exude AST Parser not available"
            try:
                result = self.components['exude_ast'].parse_directory(codebase_path)
                total_files = result.get('total_files', 0)
                return f"Parsed {total_files} files into AST representation"
            except Exception as e:
                return f"Error: {str(e)}"
        
        self.agents['exude_ast'].register_for_llm(name="parse_ast", description="Parse codebase into AST representation")(parse_ast)
        self.agents['exude_ast'].register_for_execution(name="parse_ast")(parse_ast)
        
        # Exude Dependency Agent tools
        def resolve_dependencies(requirements_path: str, codebase_path: str = None) -> str:
            """Resolve dependencies and find CVEs"""
            if not self.components.get('exude_dependency'):
                return "Exude Dependency Resolver not available"
            try:
                result = self.components['exude_dependency'].resolve_dependencies(
                    requirements_path=requirements_path,
                    codebase_path=codebase_path,
                    use_rag=True
                )
                vulnerabilities = result.get('vulnerabilities', {})
                return f"Found vulnerabilities in {len(vulnerabilities)} packages"
            except Exception as e:
                return f"Error: {str(e)}"
        
        self.agents['exude_dependency'].register_for_llm(name="resolve_dependencies", description="Resolve dependencies and find CVEs")(resolve_dependencies)
        self.agents['exude_dependency'].register_for_execution(name="resolve_dependencies")(resolve_dependencies)
        
        # Phantom Alert Agent tools
        def predict_false_positive(alert_data: Dict) -> str:
            """Predict if alert is false positive"""
            if not self.components.get('phantom'):
                return "Phantom System not available"
            try:
                from phantom.ml.trainer import predict_alert
                result = predict_alert(alert_data)
                return f"Prediction: {result.get('label')}, Probability: {result.get('probability', 0):.2f}"
            except Exception as e:
                return f"Error: {str(e)}"
        
        self.agents['phantom_alert'].register_for_llm(name="predict_false_positive", description="Predict if alert is false positive")(predict_false_positive)
        self.agents['phantom_alert'].register_for_execution(name="predict_false_positive")(predict_false_positive)
        
        # Log Analyst Agent tools
        def analyze_logs(query: str) -> str:
            """Analyze logs using RAG system"""
            if not self.components.get('log_rag'):
                return "Log RAG System not available"
            try:
                knowledge = self.components['log_rag'].retrieve_knowledge(query, top_k=5)
                log_data = self.components['log_rag'].retrieve_log_data(query, top_k=10)
                return f"Retrieved {len(knowledge)} knowledge docs and {len(log_data)} log chunks"
            except Exception as e:
                return f"Error: {str(e)}"
        
        self.agents['log_analyst'].register_for_llm(name="analyze_logs", description="Analyze logs using RAG system")(analyze_logs)
        self.agents['log_analyst'].register_for_execution(name="analyze_logs")(analyze_logs)
    
    def _create_groupchat(self):
        """Create AutoGen GroupChat"""
        agent_list = [
            self.agents['code_security'],
            self.agents['exude_ast'],
            self.agents['exude_dependency'],
            self.agents['phantom_alert'],
            self.agents['log_analyst'],
            self.agents['fusion']
        ]
        
        self.groupchat = GroupChat(
            agents=agent_list,
            messages=[],
            max_round=15,
            speaker_selection_method="round_robin"  # Can also use "auto" for LLM-based selection
        )
        
        self.manager = GroupChatManager(
            groupchat=self.groupchat,
            llm_config=self.llm_config
        )
        
        logger.info(f"GroupChat created with {len(agent_list)} agents")
    
    def analyze_security(self, query: str, codebase_path: str = None, 
                        requirements_path: str = None, log_files: List[Path] = None) -> Dict[str, Any]:
        """
        Run comprehensive security analysis using AutoGen GroupChat
        
        Args:
            query: Security analysis query
            codebase_path: Path to codebase
            requirements_path: Path to requirements.txt
            log_files: List of log file paths
        
        Returns:
            Dict with analysis results
        """
        logger.info(f"Starting AutoGen security analysis: {query}")
        
        # Build context message
        context_parts = [f"Security Analysis Query: {query}"]
        
        if codebase_path:
            context_parts.append(f"Codebase Path: {codebase_path}")
        
        if requirements_path:
            context_parts.append(f"Requirements Path: {requirements_path}")
        
        if log_files:
            context_parts.append(f"Log Files: {len(log_files)} files")
        
        context_message = "\n".join(context_parts)
        
        # Start GroupChat
        try:
            # Use any agent to initiate chat with manager
            # The manager will route to appropriate agents
            result = self.agents['code_security'].initiate_chat(
                self.manager,
                message=context_message,
                max_turns=15
            )
            
            # Extract messages from GroupChat
            messages = self.groupchat.messages
            
            # Process agent responses and execute actual tool calls
            processed_responses = self._process_agent_responses(messages, codebase_path, requirements_path, log_files)
            
            return {
                'status': 'success',
                'query': query,
                'messages': messages,
                'final_message': messages[-1]['content'] if messages else None,
                'agent_responses': self._extract_agent_responses(messages),
                'processed_results': processed_responses
            }
            
        except Exception as e:
            logger.error(f"Error in AutoGen analysis: {e}")
            import traceback
            traceback.print_exc()
            return {
                'status': 'error',
                'error': str(e),
                'query': query
            }
    
    def _process_agent_responses(self, messages: List[Dict], codebase_path: str = None,
                                  requirements_path: str = None, log_files: List[Path] = None) -> Dict:
        """Process agent responses and execute actual tool calls"""
        results = {}
        
        # Check if agents requested specific analyses
        for message in messages:
            content = message.get('content', '').lower()
            agent_name = message.get('name', '')
            
            # Code Security Agent requests
            if 'code_security' in agent_name or 'data flow' in content:
                if codebase_path and self.components.get('data_flow'):
                    try:
                        result = self.components['data_flow'].analyze_codebase(codebase_path)
                        results['data_flows'] = result.get('vulnerable_paths', [])
                    except Exception as e:
                        logger.error(f"Data flow analysis error: {e}")
            
            # Exude AST Agent requests
            if 'exude_ast' in agent_name or 'ast' in content:
                if codebase_path and self.components.get('exude_ast'):
                    try:
                        result = self.components['exude_ast'].parse_directory(codebase_path)
                        results['ast_representation'] = result
                    except Exception as e:
                        logger.error(f"AST parsing error: {e}")
            
            # Exude Dependency Agent requests
            if 'exude_dependency' in agent_name or 'dependency' in content or 'cve' in content:
                if requirements_path and self.components.get('exude_dependency'):
                    try:
                        result = self.components['exude_dependency'].resolve_dependencies(
                            requirements_path=requirements_path,
                            codebase_path=codebase_path,
                            use_rag=True
                        )
                        results['dependency_analysis'] = result
                    except Exception as e:
                        logger.error(f"Dependency resolution error: {e}")
            
            # Log Analyst Agent requests
            if 'log_analyst' in agent_name or 'log' in content:
                if log_files and self.components.get('log_rag'):
                    try:
                        # Index log files if needed
                        for log_file in log_files:
                            if log_file.exists():
                                self.components['log_rag'].index_log_data(log_file)
                        results['logs_indexed'] = len(log_files)
                    except Exception as e:
                        logger.error(f"Log indexing error: {e}")
        
        return results
    
    def _extract_agent_responses(self, messages: List[Dict]) -> Dict[str, List[str]]:
        """Extract responses by agent"""
        agent_responses = {agent_name: [] for agent_name in self.agents.keys()}
        
        for message in messages:
            if 'name' in message and message['name'] in agent_responses:
                agent_responses[message['name']].append(message.get('content', ''))
        
        return agent_responses
    
    def chat(self, message: str) -> str:
        """Simple chat interface"""
        result = self.analyze_security(message)
        if result['status'] == 'success':
            return result.get('final_message', 'No response')
        else:
            return f"Error: {result.get('error', 'Unknown error')}"


def main():
    """Test the True AutoGen system"""
    print("Initializing True AutoGen Security System...")
    
    try:
        system = TrueAutoGenSecuritySystem()
        print("✅ System initialized successfully!")
        print(f"✅ {len(system.agents)} agents created")
        print(f"✅ GroupChat created with {len(system.groupchat.agents)} agents")
        
        # Test query
        query = "Analyze my codebase for security vulnerabilities"
        print(f"\n🔍 Running analysis: {query}")
        
        result = system.analyze_security(
            query=query,
            codebase_path="sample_codebase"
        )
        
        print(f"\n📊 Results:")
        print(f"Status: {result['status']}")
        if result['status'] == 'success':
            print(f"Messages: {len(result.get('messages', []))}")
            print(f"\nFinal Response:\n{result.get('final_message', 'N/A')}")
        
    except ImportError as e:
        print(f"❌ AutoGen not available: {e}")
        print("Install with: pip install pyautogen")
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()

