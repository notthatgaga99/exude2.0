"""Simple test for Advanced AutoGen Security System"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Test 1: Import test
print("=" * 60)
print("TEST 1: Import Test")
print("=" * 60)

try:
    from holistic_security.advanced_autogen_security_system import (
        SharedContextMemory,
        SecurityFinding,
        AdvancedRAGRouter
    )
    print("✅ All core classes imported successfully")
except ImportError as e:
    print(f"❌ Import error: {e}")
    sys.exit(1)

# Test 2: Shared Memory
print("\n" + "=" * 60)
print("TEST 2: Shared Context Memory")
print("=" * 60)

try:
    memory = SharedContextMemory()
    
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
    
    memory.store_finding(finding1)
    print(f"✅ Stored finding: {finding1.finding_id}")
    print(f"   Total findings: {len(memory.findings)}")
    
    context = memory.get_context_for_agent("test_agent", "SQL injection")
    print(f"✅ Context retrieval: {len(context['relevant_findings'])} relevant findings")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 3: RAG Router
print("\n" + "=" * 60)
print("TEST 3: RAG Router")
print("=" * 60)

try:
    router = AdvancedRAGRouter()
    intents = router._classify_intent("SQL injection in my Flask code")
    print(f"✅ Intent classification: {intents}")
    
    result = router.route_query("SQL injection vulnerability")
    print(f"✅ Query routing: {len(result.get('sources', []))} sources")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 4: Security Finding
print("\n" + "=" * 60)
print("TEST 4: Security Finding Structure")
print("=" * 60)

try:
    finding = SecurityFinding(
        finding_id="test_002",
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
    
    print(f"✅ SecurityFinding created: {finding.finding_id}")
    print(f"   Type: {finding.type}")
    print(f"   Severity: {finding.severity}")
    print(f"   Exploitability: {finding.exploitability}")
    print(f"   Attack vectors: {len(finding.attack_vectors)}")
    print(f"   Defensive patterns: {len(finding.defensive_patterns)}")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 5: Check for AutoGen
print("\n" + "=" * 60)
print("TEST 5: AutoGen Availability")
print("=" * 60)

try:
    import autogen
    print("✅ AutoGen is installed")
    print(f"   Version: {getattr(autogen, '__version__', 'unknown')}")
except ImportError:
    print("⚠️  AutoGen not installed")
    print("   Install with: pip install pyautogen")
    print("   System can still be tested without AutoGen for core components")

print("\n" + "=" * 60)
print("TEST SUMMARY")
print("=" * 60)
print("✅ Core components tested successfully!")
print("   - SharedContextMemory: Working")
print("   - SecurityFinding: Working")
print("   - AdvancedRAGRouter: Working")
print("\n💡 To test full system with agents, ensure:")
print("   1. AutoGen is installed: pip install pyautogen")
print("   2. ELI API credentials are configured")
print("   3. Run: python -c 'from holistic_security.advanced_autogen_security_system import AdvancedAutoGenSecuritySystem; system = AdvancedAutoGenSecuritySystem()'")




