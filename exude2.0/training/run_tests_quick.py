"""
Quick test run - execute first 3 tests to verify setup
"""

import sys
import json
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("QUICK TEST RUN - Verifying Setup")
print("=" * 70)
print()

# Check imports
print("Step 1: Checking imports...")
try:
    import autogen
    print("✅ AutoGen imported")
except ImportError as e:
    print(f"❌ AutoGen import failed: {e}")
    sys.exit(1)

try:
    from training.query_test_suite import QueryTestSuite
    from training.response_recorder import ResponseRecorder
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    print("✅ All modules imported")
except ImportError as e:
    print(f"❌ Import failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print()

# Initialize
print("Step 2: Initializing components...")
try:
    suite = QueryTestSuite()
    print(f"✅ Test suite loaded: {len(suite.query_cases)} queries")
    
    recorder = ResponseRecorder(output_dir="recorded_responses")
    print("✅ Response recorder initialized")
    
    system = EnhancedAutoGenSecuritySystem()
    print("✅ Enhanced AutoGen System initialized")
except Exception as e:
    print(f"❌ Initialization failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print()

# Run first 3 tests
print("=" * 70)
print("RUNNING FIRST 3 TESTS")
print("=" * 70)
print()

import time

test_cases = suite.query_cases[:3]  # First 3 tests

for i, query_case in enumerate(test_cases, 1):
    print(f"Test {i}/3: {query_case.query_id}")
    print(f"  Type: {query_case.query_type}")
    print(f"  Query: {query_case.query[:80]}...")
    
    start_time = time.time()
    
    try:
        # Execute test
        result = suite.run_query_test(query_case, system)
        
        response_time = time.time() - start_time
        
        # Record response
        recorded = recorder.record_response(
            query_id=query_case.query_id,
            query=query_case.query,
            query_type=query_case.query_type,
            query_category=query_case.category,
            expected_behavior=query_case.expected_behavior,
            response_text=result.response,
            status=result.status,
            response_time=response_time,
            findings_count=result.findings_count,
            codebase_path=query_case.codebase_path
        )
        
        print(f"  ✅ Status: {result.status}")
        print(f"  ✅ Quality: {recorded.response_quality_score:.2f}")
        print(f"  ✅ Response time: {response_time:.1f}s")
        print(f"  ✅ Findings: {result.findings_count}")
        print()
        
    except Exception as e:
        print(f"  ❌ Error: {e}")
        import traceback
        traceback.print_exc()
        print()

# Save results
print("=" * 70)
print("SAVING RESULTS")
print("=" * 70)
print()

try:
    json_file = recorder.save_all_responses()
    print(f"✅ JSON report: {json_file}")
    
    md_file = recorder.generate_markdown_report()
    print(f"✅ Markdown report: {md_file}")
except Exception as e:
    print(f"⚠️  Error saving reports: {e}")

print()
print("=" * 70)
print("QUICK TEST COMPLETE")
print("=" * 70)
print(f"Tests executed: {len(test_cases)}")
print(f"Responses recorded: {len(recorder.recorded_responses)}")
print()




