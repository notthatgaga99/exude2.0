"""Quick start script for AutoGen security agents."""

from autogen import ConversableAgent, GroupChat, GroupChatManager

# LLM Configuration (using ELI API)
from shared.config import get_config
config = get_config()
eli_config = config.get_section("eli") if hasattr(config, 'get_section') else {}

llm_config = {
    "config_list": [{
        "model": eli_config.get("model", "mistral3.2-24b"),
        "base_url": "https://llm.example.invalid/api/v1/llm",
        "api_type": "open_ai",
        "api_key": eli_config.get("api_key", "")
    }],
    "temperature": eli_config.get("temperature", 0.1),  # Low temperature for security analysis
    "timeout": eli_config.get("timeout", 300),
    "max_tokens": 8192  # Increased for large model context
}

# Agent 1: Code Security Analyst
code_security_agent = ConversableAgent(
    name="code_security_analyst",
    system_message="""You are a code security analyst specializing in:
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
    llm_config=llm_config,
    human_input_mode="NEVER",
    max_consecutive_auto_reply=5,
    code_execution_config=False  # Security: no code execution
)

# Agent 2: Runtime Security Analyst
runtime_security_agent = ConversableAgent(
    name="runtime_security_analyst",
    system_message="""You are a runtime security analyst specializing in:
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
    llm_config=llm_config,
    human_input_mode="NEVER",
    max_consecutive_auto_reply=5
)

# Agent 3: Infrastructure Security Analyst
infrastructure_security_agent = ConversableAgent(
    name="infrastructure_security_analyst",
    system_message="""You are an infrastructure security analyst specializing in:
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
    llm_config=llm_config,
    human_input_mode="NEVER",
    max_consecutive_auto_reply=5
)

# Agent 4: Fusion Intelligence Agent
fusion_agent = ConversableAgent(
    name="fusion_intelligence",
    system_message="""You are a senior security intelligence analyst providing holistic security insights.

    Your role:
    - Synthesize findings from all security domains
    - Correlate threats across code, runtime, infrastructure, and data
    - Identify attack patterns and relationships
    - Assess overall security posture
    - Generate comprehensive security reports
    - Prioritize remediation actions
    
    You provide strategic, actionable security intelligence that combines
    all domains into a unified security assessment.""",
    llm_config=llm_config,
    human_input_mode="NEVER",
    max_consecutive_auto_reply=5
)

# User Proxy (entry point)
user_proxy = ConversableAgent(
    name="user_proxy",
    human_input_mode="TERMINATE",  # Human reviews final response
    max_consecutive_auto_reply=0,
    llm_config=False  # User proxy doesn't need LLM
)

# GroupChat
groupchat = GroupChat(
    agents=[
        user_proxy,
        code_security_agent,
        runtime_security_agent,
        infrastructure_security_agent,
        fusion_agent
    ],
    messages=[],
    max_round=12,  # Allow thorough discussion
    speaker_selection_method="round_robin"  # Fair agent participation
)

# Manager
manager = GroupChatManager(
    groupchat=groupchat,
    llm_config=llm_config
)


def query_security(query: str):
    """Query the security system.
    
    Args:
        query: Security-related query
    
    Returns:
        Response from the security agents
    """
    print(f"\n🔍 Query: {query}\n")
    print("=" * 80)
    
    # Initiate conversation
    user_proxy.initiate_chat(
        manager,
        message=query
    )
    
    # Get final response
    if groupchat.messages:
        final_message = groupchat.messages[-1]
        print("\n" + "=" * 80)
        print(f"✅ Final Response from {final_message.get('name', 'unknown')}:")
        print("=" * 80)
        print(final_message.get("content", "No response"))
        return final_message.get("content", "")
    
    return "No response generated"


if __name__ == "__main__":
    # Test query
    test_query = "What are the security vulnerabilities in my codebase and how should I prioritize fixing them?"
    
    print("🚀 Starting AutoGen Security System...")
    print("Make sure Ollama is running: ollama serve")
    print()
    
    try:
        response = query_security(test_query)
        print("\n✅ Query completed!")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        print("\nTroubleshooting:")
        print("1. Make sure Ollama is running: ollama serve")
        print("2. Make sure llama3.1:8b model is available: ollama pull llama3.1:8b")
        print("3. Check AutoGen is installed: pip install pyautogen")



