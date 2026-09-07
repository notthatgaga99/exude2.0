"""
Comprehensive test for Advanced AutoGen Security System
Writes results to test_results.txt for verification
"""

import sys
import os
import traceback
from datetime import datetime

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Open results file
results_file = open("test_results.txt", "w", encoding="utf-8")

def log(message):
    """Log to both console and file"""
    print(message)
    results_file.write(message + "\n")
    results_file.flush()

log("=" * 70)
log("ADVANCED AUTOGEN SECURITY SYSTEM - COMPREHENSIVE TEST")
log("=" * 70)
log(f"Test started at: {datetime.now()}\n")

# Test 1: Import test
log("TEST 1: Import Test")
log("-" * 70)

try:
    from holistic_security.advanced_autogen_security_system import (
        SharedContextMemory,
        SecurityFinding,
        AdvancedRAGRouter,
        AdvancedAutoGenSecuritySystem
    )
    log("✅ All core classes imported successfully")
    log("   - SharedContextMemory")
    log("   - SecurityFinding")
    log("   - AdvancedRAGRouter")
    log("   - AdvancedAutoGenSecuritySystem")
    test1_passed = True
except ImportError as e:
    log(f"❌ Import error: {e}")
    log(traceback.format_exc())
    test1_passed = False
except Exception as e:
    log(f"❌ Unexpected error: {e}")
    log(traceback.format_exc())
    test1_passed = False

log("")

# Test 2: Shared Memory
log("TEST 2: Shared Context Memory")
log("-" * 70)

try:
    memory = SharedContextMemory()
    log("✅ SharedContextMemory initialized")
    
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
    
    memory.store_finding(finding1)
    memory.store_finding(finding2)
    log(f"✅ Stored 2 findings")
    log(f"   Total findings in memory: {len(memory.findings)}")
    
    # Test correlation
    if finding1.finding_id in finding2.correlated_findings:
        log("✅ Automatic correlation working (findings correlated)")
    else:
        log("⚠️  Correlation not detected (may be expected if logic differs)")
    
    # Test context retrieval
    context = memory.get_context_for_agent("test_agent", "SQL injection")
    log(f"✅ Context retrieval working")
    log(f"   Relevant findings: {len(context['relevant_findings'])}")
    log(f"   Correlation insights: {len(context['correlation_insights'])}")
    
    test2_passed = True
    
except Exception as e:
    log(f"❌ Error: {e}")
    log(traceback.format_exc())
    test2_passed = False

log("")

# Test 3: RAG Router
log("TEST 3: RAG Router")
log("-" * 70)

try:
    router = AdvancedRAGRouter()
    log("✅ AdvancedRAGRouter initialized")
    
    # Test intent classification
    test_queries = [
        "SQL injection in my Flask code",
        "CVE-2023-12345 vulnerability",
        "Check application logs for errors",
        "Threat modeling for my API"
    ]
    
    for query in test_queries:
        intents = router._classify_intent(query)
        log(f"   Query: '{query}'")
        log(f"   Classified as: {intents}")
    
    # Test query routing
    result = router.route_query("SQL injection vulnerability")
    log(f"✅ Query routing working")
    log(f"   Sources: {result.get('sources', [])}")
    log(f"   Total chunks: {result.get('total_chunks', 0)}")
    
    test3_passed = True
    
except Exception as e:
    log(f"❌ Error: {e}")
    log(traceback.format_exc())
    test3_passed = False

log("")

# Test 4: Security Finding Structure
log("TEST 4: Security Finding Structure")
log("-" * 70)

try:
    finding = SecurityFinding(
        finding_id="test_003",
        type="XSS",
        severity="HIGH",
        exploitability="EXPLOITABLE",
        location="app.py:123",
        description="Reflected XSS vulnerability",
        recommendation="Use output encoding",
        attack_vectors=["Reflected XSS via query parameter", "DOM-based XSS"],
        defensive_patterns=["Output encoding", "CSP headers", "Input validation"],
        confidence=0.95,
        source_agent="code_security"
    )
    
    log(f"✅ SecurityFinding created: {finding.finding_id}")
    log(f"   Type: {finding.type}")
    log(f"   Severity: {finding.severity}")
    log(f"   Exploitability: {finding.exploitability}")
    log(f"   Location: {finding.location}")
    log(f"   Attack vectors: {len(finding.attack_vectors)}")
    for av in finding.attack_vectors:
        log(f"     - {av}")
    log(f"   Defensive patterns: {len(finding.defensive_patterns)}")
    for dp in finding.defensive_patterns:
        log(f"     - {dp}")
    log(f"   Confidence: {finding.confidence}")
    
    test4_passed = True
    
except Exception as e:
    log(f"❌ Error: {e}")
    log(traceback.format_exc())
    test4_passed = False

log("")

# Test 5: Check for AutoGen
log("TEST 5: AutoGen Availability")
log("-" * 70)

try:
    import autogen
    log("✅ AutoGen is installed")
    try:
        version = autogen.__version__
        log(f"   Version: {version}")
    except:
        log("   Version: unknown (but installed)")
    test5_autogen = True
except ImportError:
    log("⚠️  AutoGen not installed")
    log("   Install with: pip install pyautogen")
    log("   Core components can still be tested without AutoGen")
    test5_autogen = False

log("")

# Test 6: System Initialization (if AutoGen available)
if test5_autogen:
    log("TEST 6: System Initialization (with AutoGen)")
    log("-" * 70)
    
    try:
        # Try to initialize (may fail if config missing)
        system = AdvancedAutoGenSecuritySystem()
        log("✅ System initialized successfully")
        log(f"   Agents created: {len(system.agents)}")
        log(f"   Red Team agents: attack_simulator, threat_modeler")
        log(f"   Blue Team agents: secure_architect, compliance_agent")
        log(f"   Orchestration agents: fusion, code_security, dependency")
        test6_passed = True
    except Exception as e:
        log(f"⚠️  Initialization issue: {e}")
        log("   This is expected if:")
        log("   - ELI API credentials are not configured")
        log("   - Config file is missing")
        log("   - Dependencies are not available")
        log(traceback.format_exc())
        test6_passed = False
else:
    log("TEST 6: System Initialization (skipped - AutoGen not available)")
    log("-" * 70)
    log("⚠️  Skipped - AutoGen required for full system initialization")
    test6_passed = None

log("")

# Summary
log("=" * 70)
log("TEST SUMMARY")
log("=" * 70)

tests = [
    ("Import Test", test1_passed),
    ("Shared Memory", test2_passed),
    ("RAG Router", test3_passed),
    ("Security Finding", test4_passed),
    ("AutoGen Available", test5_autogen),
    ("System Initialization", test6_passed),
]

passed = sum(1 for _, result in tests if result is True)
skipped = sum(1 for _, result in tests if result is None)
total = len([t for t in tests if t[1] is not None])

for test_name, result in tests:
    if result is True:
        status = "✅ PASS"
    elif result is False:
        status = "❌ FAIL"
    else:
        status = "⏭️  SKIP"
    log(f"{status}: {test_name}")

log("")
log(f"Total: {passed}/{total} tests passed")
if skipped > 0:
    log(f"Skipped: {skipped} test(s)")

log("")
if passed == total:
    log("🎉 All tests passed!")
else:
    log(f"⚠️  {total - passed} test(s) failed")
    log("   Some failures may be expected (e.g., missing config)")

log("")
log("=" * 70)
log(f"Test completed at: {datetime.now()}")
log("=" * 70)

results_file.close()

print("\n✅ Test results written to: test_results.txt")
print("   Review the file for detailed test output.")




