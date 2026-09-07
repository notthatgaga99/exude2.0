"""
Complete Master Demo
Shows everything working together - Communication, Metrics, Bias Detection
"""

import sys
from pathlib import Path
import time
import json

sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.agent_router import AgentMessageRouter
from shared.agent_communicator import AgentCommunicator
from shared.agent_communication import MessageType, MessagePriority
from metrics.metrics_aggregator import MetricsAggregator
from holistic_security.bias_detector import BiasDetector

def demo_complete_system():
    """Complete demo of all systems working together"""
    
    print("=" * 80)
    print("COMPLETE SYSTEM DEMO - MASTERING EVERYTHING")
    print("=" * 80)
    print()
    
    # ============================================
    # PART 1: Communication Framework
    # ============================================
    print("PART 1: Cross-Agent Communication")
    print("-" * 80)
    
    router = AgentMessageRouter()
    
    # Register agents
    router.register_agent(
        "code_security_agent",
        ["code_analysis", "vulnerability_detection"],
        "Analyzes code for security vulnerabilities"
    )
    router.register_agent(
        "dependency_resolver_agent",
        ["dependency_resolution", "conflict_detection"],
        "Resolves dependency conflicts"
    )
    router.register_agent(
        "fusion_agent",
        ["synthesis", "correlation"],
        "Synthesizes findings from all agents"
    )
    
    # Create communicators
    code_agent = AgentCommunicator("code_security_agent", router)
    dep_agent = AgentCommunicator("dependency_resolver_agent", router)
    fusion_agent = AgentCommunicator("fusion_agent", router)
    
    print("✅ Agents registered and communicators created")
    
    # Simulate workflow
    print("\nSimulating agent workflow...")
    
    # Step 1: Code agent finds vulnerability
    finding = code_agent.share_finding(
        finding={
            "type": "SQL Injection",
            "severity": "HIGH",
            "file": "app.py",
            "line": 42,
            "code": "query = f'SELECT * FROM users WHERE id={user_id}'"
        },
        to_agents=["fusion_agent"],
        priority=MessagePriority.CRITICAL
    )
    print(f"   📍 Code agent shared finding: {finding[0].subject}")
    
    # Step 2: Code agent requests dependency analysis
    request = code_agent.request(
        to_agent="dependency_resolver_agent",
        subject="Check dependencies for vulnerable package",
        request_content={
            "package": "sqlalchemy",
            "version": "1.4.0",
            "reason": "SQL injection vulnerability found"
        },
        priority=MessagePriority.HIGH
    )
    print(f"   📤 Code agent requested: {request.subject}")
    
    # Step 3: Dependency agent responds
    time.sleep(0.1)  # Simulate processing
    response = dep_agent.respond(
        to_message=request,
        response_content={
            "analysis": "Package is up-to-date",
            "recommendations": ["Use parameterized queries"],
            "related_findings": ["SQL injection in app.py:42"]
        },
        success=True
    )
    print(f"   📥 Dependency agent responded: {response.subject}")
    
    # Step 4: Acknowledge
    router.acknowledge_message(finding[0].message_id, "fusion_agent", "Processing")
    print(f"   ✅ Fusion agent acknowledged finding")
    
    # ============================================
    # PART 2: Metrics Tracking
    # ============================================
    print("\n" + "=" * 80)
    print("PART 2: Metrics Tracking")
    print("-" * 80)
    
    metrics = MetricsAggregator()
    
    # Track communication
    metrics.communication_metrics.record_message("code_security_agent", "dependency_resolver_agent")
    metrics.communication_metrics.record_message("dependency_resolver_agent", "code_security_agent")
    metrics.communication_metrics.record_message("code_security_agent", "fusion_agent")
    metrics.communication_metrics.record_response_time(0.1)
    metrics.communication_metrics.record_acknowledgment(True)
    
    # Track detection
    metrics.detection_metrics.record_detection(True, True, "SQL Injection")
    metrics.detection_metrics.record_detection(True, True, "SQL Injection")
    metrics.detection_metrics.record_detection(True, False, "XSS")  # False positive
    
    # Track bias
    metrics.bias_metrics.record_detection(
        language="Python",
        framework="Flask",
        vuln_type="SQL Injection",
        severity="HIGH"
    )
    metrics.bias_metrics.record_detection(
        language="Python",
        framework="Django",
        vuln_type="SQL Injection",
        severity="HIGH",
        is_false_positive=True
    )
    
    print("✅ Metrics recorded")
    
    # ============================================
    # PART 3: Comprehensive Report
    # ============================================
    print("\n" + "=" * 80)
    print("PART 3: Comprehensive Metrics Report")
    print("-" * 80)
    
    report = metrics.get_comprehensive_report()
    
    print(f"\n📊 Overall System Score: {report['overall_score']:.2%}")
    print(f"\n📡 Communication:")
    print(f"   Health Score: {report['communication']['communication_health_score']:.2%}")
    print(f"   Total Messages: {report['communication']['total_messages']}")
    print(f"   Avg Response Time: {report['communication']['average_response_time']:.2f}s")
    print(f"   Acknowledgment Rate: {report['communication']['acknowledgment_rate']:.2%}")
    
    print(f"\n🎯 Detection:")
    print(f"   Precision: {report['detection']['precision']:.2%}")
    print(f"   Recall: {report['detection']['recall']:.2%}")
    print(f"   F1 Score: {report['detection']['f1_score']:.2%}")
    print(f"   True Positives: {report['detection']['true_positives']}")
    print(f"   False Positives: {report['detection']['false_positives']}")
    
    print(f"\n⚖️  Bias Analysis:")
    print(f"   Bias Score: {report['bias']['bias_score']:.2%}")
    biases = report['bias']['detected_biases']
    if biases.get("language_bias", {}).get("detected"):
        print(f"   ⚠️  Language Bias: {biases['language_bias']['recommendation']}")
    if biases.get("framework_bias", {}).get("detected"):
        print(f"   ⚠️  Framework Bias: {biases['framework_bias']['recommendation']}")
    
    print(f"\n💡 Recommendations:")
    for i, rec in enumerate(report['recommendations'], 1):
        print(f"   {i}. {rec}")
    
    # ============================================
    # PART 4: Router Statistics
    # ============================================
    print("\n" + "=" * 80)
    print("PART 4: Communication Router Statistics")
    print("-" * 80)
    
    stats = router.get_router_stats()
    print(f"\n📈 Router Stats:")
    print(f"   Total Messages: {stats['total_messages']}")
    print(f"   Pending Responses: {stats['pending_responses']}")
    print(f"   Registered Agents: {len(stats['registered_agents'])}")
    print(f"   Conversation Threads: {stats['conversation_threads']}")
    print(f"\n   Messages by Type:")
    for msg_type, count in stats['messages_by_type'].items():
        if count > 0:
            print(f"     {msg_type}: {count}")
    
    # ============================================
    # PART 5: Bias Detection Analysis
    # ============================================
    print("\n" + "=" * 80)
    print("PART 5: Bias Detection Analysis")
    print("-" * 80)
    
    detector = BiasDetector()
    
    # Analyze detections
    detections = [
        {"type": "SQL Injection", "language": "Python", "framework": "Django", "severity": "HIGH"},
        {"type": "SQL Injection", "language": "Python", "framework": "Flask", "severity": "HIGH"},
        {"type": "XSS", "language": "JavaScript", "framework": "React", "severity": "MEDIUM"},
    ]
    
    analysis = detector.analyze_detection_patterns(detections)
    
    print(f"\n🔍 Bias Analysis:")
    biases = analysis['biases_detected']
    
    if biases.get("language_bias", {}).get("detected"):
        print(f"   ⚠️  {biases['language_bias']['recommendation']}")
    else:
        print("   ✅ No significant language bias")
    
    if biases.get("framework_bias", {}).get("detected"):
        print(f"   ⚠️  {biases['framework_bias']['recommendation']}")
    else:
        print("   ✅ No significant framework bias")
    
    print(f"\n   Distribution:")
    print(f"     Languages: {analysis['distribution']['languages']}")
    print(f"     Frameworks: {analysis['distribution']['frameworks']}")
    print(f"     Vulnerability Types: {analysis['distribution']['vulnerability_types']}")
    
    # ============================================
    # SUMMARY
    # ============================================
    print("\n" + "=" * 80)
    print("🎓 MASTERY ACHIEVED!")
    print("=" * 80)
    print("\n✅ You've successfully implemented:")
    print("   1. Perfect cross-agent communication (structured messages)")
    print("   2. Comprehensive metrics system (communication, detection, bias)")
    print("   3. Bias detection and analysis")
    print("   4. Complete system integration")
    print("\n🚀 Next: Integrate with your AutoGen agents!")
    print("\n")
    
    return {
        "router": router,
        "metrics": metrics,
        "detector": detector,
        "report": report
    }

if __name__ == "__main__":
    demo_complete_system()


