"""
Check progress of complex codebase test
"""

import json
import time
from pathlib import Path

print("Checking test progress...")
print()

# Check if results file exists
results_file = Path(__file__).parent / "complex_codebase_test_results.json"
codebase_path = Path(__file__).parent / "test_codebases" / "complex_conflicted"

if results_file.exists():
    print("✅ Test completed! Results file found.")
    print()
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    print("SUMMARY:")
    print(f"  Total Tests: {results['summary']['total_tests']}")
    print(f"  Successful: {results['summary']['successful']}")
    print(f"  Success Rate: {results['summary']['success_rate']*100:.1f}%")
    print(f"  Vulnerabilities Found: {results['summary']['total_vulnerabilities_found']}")
    print(f"  Conflicts Detected: {results['summary']['total_conflicts_detected']}")
    print(f"  Average Response Time: {results['summary']['average_response_time']:.1f}s")
    print()
    print(f"Results saved to: {results_file}")
else:
    print("⏳ Test still running or not started yet...")
    print()
    
    # Check if codebase was created
    if codebase_path.exists():
        files = list(codebase_path.glob("*.py")) + list(codebase_path.glob("*.txt"))
        if files:
            print(f"✅ Codebase created ({len(files)} files)")
            print("   Files:")
            for f in files:
                print(f"     - {f.name}")
        else:
            print("⏳ Codebase directory exists but no files yet...")
    else:
        print("⏳ Codebase not created yet...")
    
    print()
    print("The test may take 10-15 minutes due to LLM calls.")
    print("Run this script again to check progress:")
    print("  python check_test_progress.py")
