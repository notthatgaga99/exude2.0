"""
Monitor edge case test progress
"""

import json
import time
from pathlib import Path

results_file = Path(__file__).parent / "edge_case_test_results.json"
codebase_path = Path(__file__).parent / "test_codebases" / "edge_cases"

print("=" * 80)
print("EDGE CASE TEST MONITOR")
print("=" * 80)
print()

# Check if codebase exists
if codebase_path.exists():
    files = list(codebase_path.glob("*.py"))
    if files:
        print(f"[OK] Codebase created: {len(files)} files")
        for f in sorted(files):
            size = f.stat().st_size
            print(f"   - {f.name} ({size} bytes)")
    else:
        print("[WAIT] Codebase directory exists but no files yet...")
else:
    print("[WAIT] Codebase not created yet...")

print()

# Check for results
if results_file.exists():
    print("[OK] EDGE CASE TESTS COMPLETED!")
    print()
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    summary = results.get('summary', {})
    print("RESULTS SUMMARY:")
    print(f"  Total Tests: {summary.get('total_tests', 0)}")
    print(f"  Successful: {summary.get('successful', 0)}")
    print(f"  Success Rate: {summary.get('success_rate', 0)*100:.1f}%")
    print(f"  Average Response Time: {summary.get('average_response_time', 0):.1f}s")
    print()
    
    # Show test details
    tests = results.get('tests', [])
    if tests:
        print("TEST DETAILS:")
        for i, test in enumerate(tests, 1):
            status = "[OK]" if test.get('success') else "[FAIL]"
            category = test.get('category', 'unknown')
            query = test.get('query', '')[:50]
            time_taken = test.get('response_time', 0)
            print(f"  [{i}] {status} [{category}] {query}... ({time_taken:.1f}s)")
    
    print()
    print(f"Full results: {results_file}")
else:
    print("[WAIT] Edge case tests are still running...")
    print()
    print("This test includes:")
    print("  - Encoding issues (1 test)")
    print("  - Concurrency/race conditions (1 test)")
    print("  - Memory leaks (1 test)")
    print("  - Cryptography issues (1 test)")
    print("  - API design vulnerabilities (1 test)")
    print("  - Extreme resistance scenarios (1 test)")
    print("  - Complex multi-issue scenarios (1 test)")
    print()
    print("Total: 7 edge case tests")
    print()
    print("Expected time: 10-15 minutes (depending on LLM response times)")
    print()
    print("Run this script again to check progress:")
    print("  python monitor_edge_cases.py")


