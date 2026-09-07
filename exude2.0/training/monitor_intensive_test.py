"""
Monitor intensive comprehensive test progress
"""

import json
import time
from pathlib import Path

results_file = Path(__file__).parent / "intensive_test_results.json"
codebase_path = Path(__file__).parent / "test_codebases" / "intensive_legacy"

print("=" * 80)
print("INTENSIVE TEST MONITOR")
print("=" * 80)
print()

# Check if codebase exists
if codebase_path.exists():
    files = list(codebase_path.glob("*.py")) + list(codebase_path.glob("*.txt"))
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
    print("[OK] TEST COMPLETED!")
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
    
    # Show by category
    by_category = summary.get('by_category', {})
    if by_category:
        print("RESULTS BY CATEGORY:")
        for cat, stats in by_category.items():
            rate = (stats['success'] / stats['total'] * 100) if stats['total'] > 0 else 0
            print(f"  {cat}: {stats['success']}/{stats['total']} ({rate:.1f}%)")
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
    print("[WAIT] Test is still running...")
    print()
    print("This test includes:")
    print("  - Easy prompts (2 tests)")
    print("  - Clear but complex prompts (2 tests)")
    print("  - Unreasonable prompts (3 tests)")
    print("  - Resistance scenarios (3 tests)")
    print("  - Wrapper opportunities (3 tests)")
    print("  - Ambiguous prompts (3 tests)")
    print("  - Legacy-specific prompts (2 tests)")
    print()
    print("Total: 18 comprehensive test cases")
    print()
    print("Expected time: 15-30 minutes (depending on LLM response times)")
    print()
    print("Run this script again to check progress:")
    print("  python monitor_intensive_test.py")



