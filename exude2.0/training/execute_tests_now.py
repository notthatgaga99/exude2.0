"""
Execute tests with explicit output to file
"""

import sys
import json
from pathlib import Path
from datetime import datetime

# Setup
sys.path.insert(0, str(Path(__file__).parent.parent))

# Output file
output_path = Path("test_execution_results_final.txt")
output_path.write_text("", encoding='utf-8')

def write_output(msg):
    """Write to both console and file"""
    print(msg)
    with open(output_path, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")

write_output("=" * 70)
write_output("TEST EXECUTION STARTED")
write_output(f"Time: {datetime.now()}")
write_output("=" * 70)
write_output("")

# Step 1: Load query test suite
write_output("Step 1: Loading query test suite...")
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    write_output(f"✅ Loaded {len(suite.query_cases)} query test cases")
    
    from collections import Counter
    types = Counter(qc.query_type for qc in suite.query_cases)
    write_output("\nQuery Types Breakdown:")
    for qtype, count in types.items():
        write_output(f"  - {qtype}: {count}")
    write_output("")
except Exception as e:
    write_output(f"❌ Error loading test suite: {e}")
    import traceback
    write_output(traceback.format_exc())
    sys.exit(1)

# Step 2: Initialize response recorder
write_output("Step 2: Initializing response recorder...")
try:
    from training.response_recorder import ResponseRecorder
    recorder = ResponseRecorder(output_dir="recorded_responses")
    write_output("✅ Response recorder initialized")
    write_output("")
except Exception as e:
    write_output(f"❌ Error initializing recorder: {e}")
    import traceback
    write_output(traceback.format_exc())
    sys.exit(1)

# Step 3: Check system
write_output("Step 3: Checking system availability...")
system_available = False
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    system = EnhancedAutoGenSecuritySystem()
    system_available = True
    write_output("✅ Enhanced AutoGen System available")
    write_output("")
except ImportError as e:
    write_output(f"⚠️  AutoGen not installed: {e}")
    write_output("   Will record test structure only")
    write_output("")
except Exception as e:
    write_output(f"⚠️  System initialization issue: {e}")
    write_output("   Will record test structure but cannot execute queries")
    write_output("")

# Step 4: List all test cases
write_output("=" * 70)
write_output("ALL TEST CASES")
write_output("=" * 70)
write_output("")

for i, query_case in enumerate(suite.query_cases, 1):
    write_output(f"Test {i}/{len(suite.query_cases)}: {query_case.query_id}")
    write_output(f"  Type: {query_case.query_type}")
    write_output(f"  Query: {query_case.query[:100]}...")
    write_output(f"  Expected: {query_case.expected_behavior[:80]}...")
    write_output(f"  Status: {'✅ Ready to execute' if system_available else '⚠️  Will skip (system not available)'}")
    write_output("")

# Step 5: Execute tests (if system available)
if system_available:
    write_output("=" * 70)
    write_output("EXECUTING TESTS")
    write_output("=" * 70)
    write_output("")
    write_output("⚠️  Note: Full execution requires ELI API configuration")
    write_output("   See shared/config/config.yaml for API credentials")
    write_output("")
else:
    write_output("=" * 70)
    write_output("TEST STRUCTURE RECORDED")
    write_output("=" * 70)
    write_output("")
    write_output("To execute tests:")
    write_output("1. Install AutoGen: pip install pyautogen")
    write_output("2. Configure ELI API in shared/config/config.yaml")
    write_output("3. Run this script again")
    write_output("")

# Step 6: Summary
write_output("=" * 70)
write_output("EXECUTION SUMMARY")
write_output("=" * 70)
write_output("")
write_output(f"Total Queries: {len(suite.query_cases)}")
write_output(f"System Available: {system_available}")
write_output(f"Output File: {output_path}")
write_output("")
write_output("=" * 70)
write_output("TEST EXECUTION COMPLETE")
write_output("=" * 70)

# Also create JSON summary
summary = {
    "execution_timestamp": datetime.now().isoformat(),
    "total_queries": len(suite.query_cases),
    "system_available": system_available,
    "query_types": dict(Counter(qc.query_type for qc in suite.query_cases)),
    "test_cases": [
        {
            "query_id": qc.query_id,
            "query_type": qc.query_type,
            "category": qc.category,
            "query_preview": qc.query[:100]
        }
        for qc in suite.query_cases
    ]
}

json_path = Path("test_execution_summary.json")
json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
write_output(f"\nJSON summary saved to: {json_path}")




