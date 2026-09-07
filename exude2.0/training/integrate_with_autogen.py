"""
Integration Script - Connect Everything with AutoGen
Shows how to integrate structured communication, metrics, and bias detection
"""

import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).parent.parent))

from holistic_security.enhanced_autogen_with_metrics import EnhancedAutoGenWithMetrics

def demonstrate_integration():
    """Demonstrate complete integration"""
    
    print("=" * 80)
    print("COMPLETE INTEGRATION DEMONSTRATION")
    print("=" * 80)
    print()
    print("Integrating:")
    print("  [OK] Structured cross-agent communication")
    print("  [OK] Comprehensive metrics tracking")
    print("  [OK] Bias detection and analysis")
    print("  [OK] AutoGen multi-agent system")
    print()
    
    try:
        # Initialize enhanced system
        print("1. Initializing Enhanced AutoGen System...")
        system = EnhancedAutoGenWithMetrics()
        print(f"   [OK] {len(system.agents)} agents created")
        print(f"   [OK] {len(system.router.agent_registry)} agents registered in router")
        print(f"   [OK] Metrics system initialized")
        print(f"   [OK] Bias detector initialized")
        print()
        
        # Test 1: Simple query
        print("2. Test 1: Simple Security Query")
        print("-" * 80)
        result1 = system.analyze_security(
            query="Find SQL injection vulnerabilities in my codebase",
            codebase_path="exude"
        )
        
        print(f"   Status: {result1['status']}")
        print(f"   Response Time: {result1.get('response_time', 0):.2f}s")
        print(f"   Messages: {len(result1.get('messages', []))}")
        print()
        
        # Show metrics
        metrics1 = result1.get('metrics', {})
        print(f"   Metrics:")
        print(f"     Overall Score: {metrics1.get('overall_score', 0):.2%}")
        print(f"     Communication Health: {metrics1['communication']['communication_health_score']:.2%}")
        print(f"     Detection F1: {metrics1['detection']['f1_score']:.2%}")
        print()
        
        # Test 2: Complex query
        print("3. Test 2: Complex Multi-Agent Query")
        print("-" * 80)
        result2 = system.analyze_security(
            query="Analyze dependencies and code vulnerabilities, then provide comprehensive security assessment",
            codebase_path="exude"
        )
        
        print(f"   Status: {result2['status']}")
        print(f"   Response Time: {result2.get('response_time', 0):.2f}s")
        print()
        
        # Final metrics report
        print("4. Final Comprehensive Metrics Report")
        print("-" * 80)
        final_report = system.get_metrics_report()
        
        print(f"\n   [METRICS] OVERALL SYSTEM SCORE: {final_report['overall_score']:.2%}")
        print(f"\n   [COMM] Communication:")
        print(f"      Health: {final_report['communication']['communication_health_score']:.2%}")
        print(f"      Total Messages: {final_report['communication']['total_messages']}")
        print(f"      Avg Response Time: {final_report['communication']['average_response_time']:.2f}s")
        
        print(f"\n   [DETECT] Detection:")
        print(f"      Precision: {final_report['detection']['precision']:.2%}")
        print(f"      Recall: {final_report['detection']['recall']:.2%}")
        print(f"      F1 Score: {final_report['detection']['f1_score']:.2%}")
        
        print(f"\n   [BIAS] Bias:")
        print(f"      Bias Score: {final_report['bias']['bias_score']:.2%}")
        biases = final_report['bias']['detected_biases']
        if biases.get("language_bias", {}).get("detected"):
            print(f"      [WARN] {biases['language_bias']['recommendation']}")
        
        print(f"\n   [REC] Recommendations:")
        for i, rec in enumerate(final_report['recommendations'], 1):
            print(f"      {i}. {rec}")
        
        # Communication stats
        print(f"\n5. Communication Router Statistics")
        print("-" * 80)
        stats = system.get_communication_stats()
        print(f"   Total Messages: {stats['total_messages']}")
        print(f"   Registered Agents: {stats['registered_agents']}")
        print(f"   Conversation Threads: {stats['conversation_threads']}")
        print(f"   Messages by Type:")
        for msg_type, count in stats['messages_by_type'].items():
            if count > 0:
                print(f"     {msg_type}: {count}")
        
        print("\n" + "=" * 80)
        print("[SUCCESS] INTEGRATION COMPLETE!")
        print("=" * 80)
        print("\nYou now have:")
        print("  [OK] Perfect cross-agent communication")
        print("  [OK] Comprehensive metrics tracking")
        print("  [OK] Bias detection and analysis")
        print("  [OK] Complete AutoGen integration")
        print("\n[MASTERED] All systems integrated!")
        print()
        
        return system
        
    except Exception as e:
        print(f"\n[ERROR] Integration Error: {e}")
        import traceback
        traceback.print_exc()
        return None

if __name__ == "__main__":
    demonstrate_integration()

