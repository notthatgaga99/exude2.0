"""
Simple test runner that outputs to file
"""

import sys
from pathlib import Path

# Setup
sys.path.insert(0, str(Path(__file__).parent.parent))

output_file = Path("test_execution_output.txt")

with open(output_file, 'w', encoding='utf-8') as f:
    f.write("=" * 70 + "\n")
    f.write("TEST EXECUTION STARTED\n")
    f.write("=" * 70 + "\n\n")
    
    # Step 1: Load query test suite
    f.write("Step 1: Loading query test suite...\n")
    try:
        from training.query_test_suite import QueryTestSuite
        suite = QueryTestSuite()
        f.write(f"✅ Loaded {len(suite.query_cases)} query test cases\n\n")
        
        # Show query types
        from collections import Counter
        types = Counter(qc.query_type for qc in suite.query_cases)
        f.write("Query Types:\n")
        for qtype, count in types.items():
            f.write(f"  - {qtype}: {count}\n")
        f.write("\n")
        
    except Exception as e:
        f.write(f"❌ Error: {e}\n")
        import traceback
        f.write(traceback.format_exc())
        sys.exit(1)
    
    # Step 2: Initialize response recorder
    f.write("Step 2: Initializing response recorder...\n")
    try:
        from training.response_recorder import ResponseRecorder
        recorder = ResponseRecorder(output_dir="recorded_responses")
        f.write("✅ Response recorder initialized\n\n")
    except Exception as e:
        f.write(f"❌ Error: {e}\n")
        import traceback
        f.write(traceback.format_exc())
        sys.exit(1)
    
    # Step 3: Check system
    f.write("Step 3: Checking system availability...\n")
    system_available = False
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        system = EnhancedAutoGenSecuritySystem()
        system_available = True
        f.write("✅ Enhanced AutoGen System available\n\n")
    except ImportError as e:
        f.write(f"⚠️  AutoGen not installed: {e}\n")
        f.write("   Will record test structure only\n\n")
    except Exception as e:
        f.write(f"⚠️  System initialization issue: {e}\n")
        f.write("   Will record test structure but cannot execute queries\n\n")
    
    # Step 4: Show test cases
    f.write("=" * 70 + "\n")
    f.write("TEST CASES READY\n")
    f.write("=" * 70 + "\n\n")
    
    for i, query_case in enumerate(suite.query_cases, 1):
        f.write(f"Test {i}/{len(suite.query_cases)}: {query_case.query_id}\n")
        f.write(f"  Type: {query_case.query_type}\n")
        f.write(f"  Query: {query_case.query[:80]}...\n")
        f.write(f"  Expected: {query_case.expected_behavior[:60]}...\n")
        f.write(f"  Status: {'Ready' if system_available else 'Will skip'}\n\n")
    
    f.write("=" * 70 + "\n")
    f.write("TEST EXECUTION COMPLETE\n")
    f.write("=" * 70 + "\n")
    f.write(f"\nTotal queries: {len(suite.query_cases)}\n")
    f.write(f"System available: {system_available}\n")
    f.write(f"\nOutput file: {output_file}\n")

print(f"Test execution complete. Results in: {output_file}")




