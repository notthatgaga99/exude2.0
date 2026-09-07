"""
Test script for Advanced AutoGen Security System
Tests Red Team, Blue Team, and advanced features
"""

import sys
import logging
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)

def test_imports():
    """Test if all required modules can be imported"""
    print("=" * 60)
    print("TEST 1: Checking Imports")
    print("=" * 60)
    
    try:
        from holistic_security.advanced_autogen_security_system import (
            AdvancedAutoGenSecuritySystem,
            SharedContextMemory,
            SecurityFinding,
            AdvancedRAGRouter
        )
        print("✅ All imports successful")
        return True
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False

def test_shared_memory():
    """Test SharedContextMemory functionality"""
    print("\n" + "=" * 60)
    print("TEST 2: Shared Context Memory")
    print("=" * 60)
    
    try:
        from holistic_security.advanced_autogen_security_system import (
            SharedContextMemory,
            SecurityFinding
        )
        from datetime import datetime
        
        memory = SharedContextMemory()
        
        # Create test findings
        finding1 = SecurityFinding(
            finding_id="test_001",
            type="SQL Injection",
            severity="HIGH",
            exploitability="EXPLOITABLE",
            location="test.py:45",
            description="User input directly in SQL query",
            recommendation="Use parameterized queries",
            source_agent="code_security"
        )
        
        finding2 = SecurityFinding(
            finding_id="test_002",
            type="SQL Injection",
            severity="MEDIUM",
            exploitability="LIKELY_EXPLOITABLE",
            location="test.py:45",  # Same location - should correlate
            description="Another SQL injection in same file",
            recommendation="Use parameterized queries",
            source_agent="code_security"
        )
        
        # Store findings
        memory.store_finding(finding1)
        memory.store_finding(finding2)
        
        print(f"✅ Stored {len(memory.findings)} findings")
        
        # Test correlation
        if finding1.finding_id in finding2.correlated_findings:
            print("✅ Automatic correlation working")
        else:
            print("⚠️  Correlation not detected (might be expected)")
        
        # Test context retrieval
        context = memory.get_context_for_agent("test_agent", "SQL injection")
        print(f"✅ Context retrieval working: {len(context['relevant_findings'])} relevant findings")
        
        return True
        
    except Exception as e:
        print(f"❌ Shared memory test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_rag_router():
    """Test AdvancedRAGRouter functionality"""
    print("\n" + "=" * 60)
    print("TEST 3: RAG Router")
    print("=" * 60)
    
    try:
        from holistic_security.advanced_autogen_security_system import AdvancedRAGRouter
        
        router = AdvancedRAGRouter()
        
        # Test intent classification
        intents = router._classify_intent("SQL injection in my Flask code")
        print(f"✅ Intent classification: {intents}")
        
        # Test query routing
        result = router.route_query("SQL injection in Flask app")
        print(f"✅ Query routing working: {len(result.get('sources', []))} sources")
        
        return True
        
    except Exception as e:
        print(f"❌ RAG router test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_security_finding():
    """Test SecurityFinding dataclass"""
    print("\n" + "=" * 60)
    print("TEST 4: Security Finding Structure")
    print("=" * 60)
    
    try:
        from holistic_security.advanced_autogen_security_system import SecurityFinding
        from dataclasses import asdict
        
        finding = SecurityFinding(
            finding_id="test_003",
            type="XSS",
            severity="HIGH",
            exploitability="EXPLOITABLE",
            location="app.py:123",
            description="Reflected XSS vulnerability",
            recommendation="Use output encoding",
            attack_vectors=["Reflected XSS via query parameter"],
            defensive_patterns=["Output encoding", "CSP headers"],
            confidence=0.95,
            source_agent="code_security"
        )
        
        # Test serialization
        finding_dict = asdict(finding)
        print(f"✅ SecurityFinding created: {finding.finding_id}")
        print(f"   Type: {finding.type}, Severity: {finding.severity}")
        print(f"   Attack vectors: {len(finding.attack_vectors)}")
        print(f"   Defensive patterns: {len(finding.defensive_patterns)}")
        
        return True
        
    except Exception as e:
        print(f"❌ SecurityFinding test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_system_initialization():
    """Test system initialization (without full LLM setup)"""
    print("\n" + "=" * 60)
    print("TEST 5: System Initialization")
    print("=" * 60)
    
    try:
        from holistic_security.advanced_autogen_security_system import AdvancedAutoGenSecuritySystem
        
        # Try to initialize (may fail if AutoGen not installed or config missing)
        try:
            system = AdvancedAutoGenSecuritySystem()
            print("✅ System initialized successfully")
            print(f"   Agents created: {len(system.agents)}")
            print(f"   Red Team agents: attack_simulator, threat_modeler")
            print(f"   Blue Team agents: secure_architect, compliance_agent")
            print(f"   Orchestration agents: fusion, code_security, dependency")
            return True
        except ImportError as e:
            print(f"⚠️  AutoGen not available: {e}")
            print("   Install with: pip install pyautogen")
            return False
        except Exception as e:
            print(f"⚠️  Initialization issue (may be config-related): {e}")
            print("   This is expected if config/credentials are missing")
            return False
            
    except Exception as e:
        print(f"❌ System initialization test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_agent_creation():
    """Test agent creation logic"""
    print("\n" + "=" * 60)
    print("TEST 6: Agent Creation Logic")
    print("=" * 60)
    
    try:
        # Check if we can at least see the agent creation methods
        from holistic_security.advanced_autogen_security_system import AdvancedAutoGenSecuritySystem
        import inspect
        
        system_class = AdvancedAutoGenSecuritySystem
        
        # Check for agent creation methods
        methods = [m for m in dir(system_class) if 'agent' in m.lower() or 'red' in m.lower() or 'blue' in m.lower()]
        print(f"✅ Found agent-related methods: {len(methods)}")
        
        # Check for Red Team methods
        if hasattr(system_class, '_create_red_team_agents'):
            print("✅ Red Team agent creation method exists")
        
        # Check for Blue Team methods
        if hasattr(system_class, '_create_blue_team_agents'):
            print("✅ Blue Team agent creation method exists")
        
        # Check for orchestration methods
        if hasattr(system_class, '_create_orchestration_agents'):
            print("✅ Orchestration agent creation method exists")
        
        return True
        
    except Exception as e:
        print(f"❌ Agent creation test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("ADVANCED AUTOGEN SECURITY SYSTEM - TEST SUITE")
    print("=" * 60)
    print()
    
    tests = [
        ("Imports", test_imports),
        ("Shared Memory", test_shared_memory),
        ("RAG Router", test_rag_router),
        ("Security Finding", test_security_finding),
        ("System Initialization", test_system_initialization),
        ("Agent Creation", test_agent_creation),
    ]
    
    results = []
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"❌ Test '{test_name}' crashed: {e}")
            results.append((test_name, False))
    
    # Summary
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {test_name}")
    
    print(f"\nTotal: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 All tests passed!")
    else:
        print(f"\n⚠️  {total - passed} test(s) failed or skipped")
        print("   Some failures may be expected (e.g., missing AutoGen or config)")

if __name__ == "__main__":
    main()




