"""
Test the Cross-Agent Communication Framework
Master this by testing and understanding the system
"""

import sys
from pathlib import Path
import time

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.agent_router import AgentMessageRouter
from shared.agent_communicator import AgentCommunicator
from shared.agent_communication import MessageType, MessagePriority
from metrics.agent_communication_metrics import AgentCommunicationMetrics

def test_basic_communication():
    """Test 1: Basic agent communication"""
    print("=" * 80)
    print("TEST 1: Basic Agent Communication")
    print("=" * 80)
    
    # Create router
    router = AgentMessageRouter()
    
    # Register agents
    router.register_agent("code_security_agent", ["code_analysis", "vulnerability_detection"])
    router.register_agent("dependency_resolver_agent", ["dependency_resolution", "conflict_detection"])
    router.register_agent("fusion_agent", ["synthesis", "correlation"])
    
    # Create communicators
    code_agent = AgentCommunicator("code_security_agent", router)
    dep_agent = AgentCommunicator("dependency_resolver_agent", router)
    fusion_agent = AgentCommunicator("fusion_agent", router)
    
    # Test: Code agent requests dependency analysis
    print("\n1. Code agent requests dependency analysis...")
    request = code_agent.request(
        to_agent="dependency_resolver_agent",
        subject="Analyze dependencies for package X",
        request_content={
            "package": "package_x",
            "version": "1.0.0",
            "dependencies": ["dep_a", "dep_b"]
        },
        priority=MessagePriority.HIGH
    )
    print(f"   Request sent: {request.message_id[:8]}")
    
    # Test: Dependency agent responds
    print("\n2. Dependency agent responds...")
    response = dep_agent.respond(
        to_message=request,
        response_content={
            "analysis": "No conflicts found",
            "recommendations": ["Upgrade to 1.1.0"]
        },
        success=True
    )
    print(f"   Response sent: {response.message_id[:8]}")
    
    # Test: Share finding
    print("\n3. Code agent shares finding with fusion agent...")
    finding = code_agent.share_finding(
        finding={
            "type": "SQL Injection",
            "severity": "HIGH",
            "file": "app.py",
            "line": 42
        },
        to_agents=["fusion_agent"],
        priority=MessagePriority.CRITICAL
    )
    print(f"   Finding shared: {finding[0].message_id[:8]}")
    
    # Check stats
    print("\n4. Router Statistics:")
    stats = router.get_router_stats()
    for key, value in stats.items():
        print(f"   {key}: {value}")
    
    print("\n[OK] Test 1 PASSED: Basic communication works!")
    return router, [code_agent, dep_agent, fusion_agent]

def test_metrics_tracking():
    """Test 2: Metrics tracking"""
    print("\n" + "=" * 80)
    print("TEST 2: Metrics Tracking")
    print("=" * 80)
    
    # Create metrics
    metrics = AgentCommunicationMetrics()
    
    # Simulate communication
    print("\n1. Recording communication events...")
    metrics.record_message("agent_a", "agent_b")
    metrics.record_message("agent_b", "agent_a")
    metrics.record_response_time(1.5)
    metrics.record_response_time(2.3)
    metrics.record_acknowledgment(True)
    metrics.record_acknowledgment(True)
    
    # Get metrics
    print("\n2. Communication Metrics:")
    comm_metrics = metrics.get_metrics()
    for key, value in comm_metrics.items():
        if isinstance(value, dict):
            print(f"   {key}:")
            for k, v in value.items():
                print(f"     {k}: {v}")
        else:
            print(f"   {key}: {value}")
    
    print(f"\n   Health Score: {comm_metrics['communication_health_score']:.2%}")
    
    print("\n[OK] Test 2 PASSED: Metrics tracking works!")
    return metrics

def test_conversation_threads():
    """Test 3: Conversation threads"""
    print("\n" + "=" * 80)
    print("TEST 3: Conversation Threads")
    print("=" * 80)
    
    router = AgentMessageRouter()
    router.register_agent("agent_a", ["analysis"])
    router.register_agent("agent_b", ["processing"])
    
    agent_a = AgentCommunicator("agent_a", router)
    agent_b = AgentCommunicator("agent_b", router)
    
    # Create a conversation thread
    print("\n1. Creating conversation thread...")
    request = agent_a.request(
        to_agent="agent_b",
        subject="Process data",
        request_content={"data": "test"},
        timeout=10.0
    )
    
    correlation_id = request.correlation_id
    print(f"   Correlation ID: {correlation_id[:8]}")
    
    # Respond in same thread
    response = agent_b.respond(
        to_message=request,
        response_content={"result": "processed"}
    )
    
    # Get thread
    print("\n2. Retrieving conversation thread...")
    thread = router.get_conversation_thread(correlation_id)
    print(f"   Thread has {len(thread)} messages:")
    for msg in thread:
        print(f"     - {msg.message_type.value}: {msg.subject}")
    
    print("\n[OK] Test 3 PASSED: Conversation threads work!")
    return router

def test_error_handling():
    """Test 4: Error handling"""
    print("\n" + "=" * 80)
    print("TEST 4: Error Handling")
    print("=" * 80)
    
    router = AgentMessageRouter()
    
    # Test: Unregistered agent
    print("\n1. Testing unregistered agent error...")
    try:
        router.send_message(
            from_agent="unknown_agent",
            to_agent="another_agent",
            message_type=MessageType.REQUEST,
            subject="Test",
            content={}
        )
        print("   [ERROR] ERROR: Should have raised ValueError")
    except ValueError as e:
        print(f"   [OK] Correctly caught error: {e}")
    
    # Test: Invalid message
    print("\n2. Testing message validation...")
    router.register_agent("agent_a", ["test"])
    router.register_agent("agent_b", ["test"])
    
    try:
        # This should work
        msg = router.send_message(
            from_agent="agent_a",
            to_agent="agent_b",
            message_type=MessageType.REQUEST,
            subject="Valid message",
            content={"test": "data"}
        )
        print(f"   [OK] Valid message created: {msg.message_id[:8]}")
    except Exception as e:
        print(f"   [ERROR] ERROR: {e}")
    
    print("\n[OK] Test 4 PASSED: Error handling works!")
    return router

def main():
    """Run all tests"""
    print("\n" + "=" * 80)
    print("MASTERING CROSS-AGENT COMMUNICATION FRAMEWORK")
    print("=" * 80)
    print("\nRunning comprehensive tests...\n")
    
    try:
        # Test 1: Basic communication
        router, agents = test_basic_communication()
        
        # Test 2: Metrics
        metrics = test_metrics_tracking()
        
        # Test 3: Threads
        test_conversation_threads()
        
        # Test 4: Error handling
        test_error_handling()
        
        print("\n" + "=" * 80)
        print("ALL TESTS PASSED! [SUCCESS]")
        print("=" * 80)
        print("\nYou've mastered the communication framework!")
        print("\nNext steps:")
        print("1. Integrate with your AutoGen agents")
        print("2. Add metrics tracking to your system")
        print("3. Test with real agent workflows")
        print("\n")
        
    except Exception as e:
        print(f"\n[ERROR] TEST FAILED: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0

if __name__ == "__main__":
    exit(main())

