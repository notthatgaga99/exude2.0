"""Quick start script for AutoGen security agents - Updated for AutoGen 0.10.x."""

import sys

try:
    from autogen_agentchat.agents import AssistantAgent
    from autogen_agentchat.teams import RoundRobinGroupChat
    AUTOGEN_NEW = True
    print("[OK] AutoGen 0.10.x imports successful")
except ImportError as e:
    AUTOGEN_NEW = False
    print(f"[ERROR] AutoGen 0.10.x imports failed: {e}")
    sys.exit(1)

# Try to get model client
try:
    from autogen_core.models import ChatCompletionClient
    MODEL_CLIENT_AVAILABLE = True
    print("[OK] Model client available (ChatCompletionClient)")
except ImportError:
    MODEL_CLIENT_AVAILABLE = False
    print("[WARNING] Model client not available")

# LLM Configuration (using ELI API)
if MODEL_CLIENT_AVAILABLE:
    try:
        from shared.config import get_config
        config = get_config()
        eli_config = config.get_section("eli") if hasattr(config, 'get_section') else {}
        
        model_client = ChatCompletionClient(
            model=eli_config.get("model", "mistral3.2-24b"),
            base_url="https://llm.example.invalid/api/v1/llm",
            api_key=eli_config.get("api_key", "")
        )
        print("[OK] Model client created with ELI API")
    except Exception as e:
        print(f"[WARNING] Could not create model client: {e}")
        print(f"[INFO] Error details: {type(e).__name__}")
        model_client = None
else:
    model_client = None
    print("[WARNING] Using None for model_client - agents may not work")

# Agent 1: Code Security Analyst
if model_client:
    code_security_agent = AssistantAgent(
        name="code_security_analyst",
        instructions="""You are a code security analyst specializing in:
        - Static code analysis (AST-based)
        - Dependency vulnerability scanning
        - CVE matching and remediation
        - SBOM generation and analysis
        
        Your expertise:
        - Python, Node.js, Java, .NET security
        - Package manager advisories (PyPI, npm, Maven, NuGet)
        - Container image vulnerabilities
        - Code pattern detection (CWE patterns)
        
        Be thorough, accurate, and provide actionable recommendations.""",
        model_client=model_client
    )
    print("[OK] Code security agent created")
else:
    print("[SKIP] Code security agent - no model client")
    code_security_agent = None

# Agent 2: Runtime Security Analyst
if model_client:
    runtime_security_agent = AssistantAgent(
        name="runtime_security_analyst",
        instructions="""You are a runtime security analyst specializing in:
        - Security alert analysis and triage
        - False-positive detection (ML-based)
        - Application log analysis
        - Performance-based threat detection
        - Error pattern analysis
        
        Your expertise:
        - Alert prioritization
        - ML model interpretation (XGBoost, SHAP)
        - Log analysis and correlation
        - Attack pattern recognition
        
        Focus on reducing false positives while catching real threats.""",
        model_client=model_client
    )
    print("[OK] Runtime security agent created")
else:
    runtime_security_agent = None

# Agent 3: Infrastructure Security Analyst
if model_client:
    infrastructure_security_agent = AssistantAgent(
        name="infrastructure_security_analyst",
        instructions="""You are an infrastructure security analyst specializing in:
        - Azure authentication security
        - Resource access monitoring
        - Network security analysis
        - Container/Kubernetes security
        - Compliance monitoring
        
        Your expertise:
        - Azure security services
        - Log Analytics queries (KQL)
        - Identity and access management
        - Network security patterns
        
        Provide infrastructure-focused security intelligence.""",
        model_client=model_client
    )
    print("[OK] Infrastructure security agent created")
else:
    infrastructure_security_agent = None

# Agent 4: Fusion Intelligence Agent
if model_client:
    fusion_agent = AssistantAgent(
        name="fusion_intelligence",
        instructions="""You are a senior security intelligence analyst providing holistic security insights.

        Your role:
        - Synthesize findings from all security domains
        - Correlate threats across code, runtime, infrastructure, and data
        - Identify attack patterns and relationships
        - Assess overall security posture
        - Generate comprehensive security reports
        - Prioritize remediation actions
        
        You provide strategic, actionable security intelligence that combines
        all domains into a unified security assessment.""",
        model_client=model_client
    )
    print("[OK] Fusion agent created")
else:
    fusion_agent = None

# Create team
if all([code_security_agent, runtime_security_agent, infrastructure_security_agent, fusion_agent]):
    team = RoundRobinGroupChat(
        participants=[
            code_security_agent,
            runtime_security_agent,
            infrastructure_security_agent,
            fusion_agent
        ],
        max_turns=12
    )
    print("[OK] Team created with 4 agents")
else:
    team = None
    print("[ERROR] Could not create team - missing agents")


def query_security(query: str):
    """Query the security system."""
    if not team:
        return "Error: Team not initialized. Check model client configuration."
    
    print(f"\n[QUERY] {query}\n")
    print("=" * 80)
    
    try:
        # Run the team
        result = team.run(task=query)
        
        print("\n" + "=" * 80)
        print("[SUCCESS] Response Generated")
        print("=" * 80)
        
        return result
    except Exception as e:
        print(f"\n[ERROR] {e}")
        import traceback
        traceback.print_exc()
        return f"Error: {str(e)}"


if __name__ == "__main__":
    print("\n" + "=" * 80)
    print("AUTOGEN SECURITY SYSTEM - QUICK START (v0.10.x)")
    print("=" * 80)
    
    if not AUTOGEN_NEW:
        print("\n[ERROR] AutoGen 0.10.x not available!")
        sys.exit(1)
    
    if not team:
        print("\n[ERROR] Team not initialized!")
        print("Troubleshooting:")
        print("1. Check model client configuration")
        print("2. Make sure Ollama is running: ollama serve")
        print("3. Make sure llama3.1:8b model is available: ollama pull llama3.1:8b")
        sys.exit(1)
    
    # Test query
    test_query = "What are the security vulnerabilities in my codebase and how should I prioritize fixing them?"
    
    print("\n[INFO] Starting AutoGen Security System...")
    print("[INFO] Make sure Ollama is running: ollama serve")
    print()
    
    try:
        response = query_security(test_query)
        print("\n[SUCCESS] Query completed!")
        if response:
            print(f"\n[RESPONSE]\n{response}")
    except Exception as e:
        print(f"\n[ERROR] {e}")
        import traceback
        traceback.print_exc()
