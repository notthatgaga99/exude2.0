"""
Monitor complex codebase test in real-time
"""

import json
import time
from pathlib import Path

results_file = Path(__file__).parent / "complex_codebase_test_results.json"
codebase_path = Path(__file__).parent / "test_codebases" / "complex_conflicted"

print("=" * 80)
print("COMPLEX CODEBASE TEST MONITOR")
print("=" * 80)
print()

# Check if codebase exists
if codebase_path.exists():
    files = list(codebase_path.glob("*.py")) + list(codebase_path.glob("*.txt"))
    if files:
        print(f"✅ Codebase created: {len(files)} files")
        for f in sorted(files):
            size = f.stat().st_size
            print(f"   - {f.name} ({size} bytes)")
    else:
        print("⏳ Codebase directory exists but no files yet...")
else:
    print("⏳ Codebase not created yet...")

print()

# Check for results
if results_file.exists():
    print("✅ TEST COMPLETED!")
    print()
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    summary = results.get('summary', {})
    print("RESULTS SUMMARY:")
    print(f"  Total Tests: {summary.get('total_tests', 0)}")
    print(f"  Successful: {summary.get('successful', 0)}")
    print(f"  Success Rate: {summary.get('success_rate', 0)*100:.1f}%")
    print(f"  Vulnerabilities Found: {summary.get('total_vulnerabilities_found', 0)}")
    print(f"  Conflicts Detected: {summary.get('total_conflicts_detected', 0)}")
    print(f"  Average Response Time: {summary.get('average_response_time', 0):.1f}s")
    print()
    
    # Show test details
    tests = results.get('tests', [])
    if tests:
        print("TEST DETAILS:")
        for i, test in enumerate(tests, 1):
            status = "✅" if test.get('success') else "❌"
            query = test.get('query', '')[:50]
            print(f"  [{i}] {status} {query}...")
            if test.get('success'):
                print(f"      Time: {test.get('response_time', 0):.1f}s")
                print(f"      Files: {len(test.get('files_analyzed', []))}")
                print(f"      Vulns: {len(test.get('vulnerabilities_found', []))}")
                print(f"      Conflicts: {len(test.get('conflicts_detected', []))}")
    
    print()
    print(f"Full results: {results_file}")
else:
    print("⏳ Test is still running...")
    print()
    print("This test involves:")
    print("  1. Creating a complex multi-file codebase")
    print("  2. Running 5 different security analysis queries")
    print("  3. Each query makes LLM API calls (may take 30-60s each)")
    print()
    print("Expected total time: 5-10 minutes")
    print()
    print("Run this script again to check progress:")
    print("  python monitor_test.py")



