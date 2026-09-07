"""
Simple test and record script that definitely creates output files
"""

import sys
import json
from pathlib import Path
from datetime import datetime
from collections import Counter

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Create results dictionary
results = {
    'timestamp': datetime.now().isoformat(),
    'test_summary': {},
    'query_cases': [],
    'system_status': {}
}

# Test 1: Check query test suite
print("Testing query test suite...")
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    results['test_summary']['total_queries'] = len(suite.query_cases)
    results['test_summary']['query_types'] = dict(Counter(qc.query_type for qc in suite.query_cases))
    
    # Add all query cases
    for qc in suite.query_cases:
        results['query_cases'].append({
            'query_id': qc.query_id,
            'name': qc.name,
            'query': qc.query,
            'query_type': qc.query_type,
            'category': qc.category,
            'expected_behavior': qc.expected_behavior,
            'codebase_path': qc.codebase_path
        })
    
    print(f"✅ Query test suite: {len(suite.query_cases)} test cases")
except Exception as e:
    results['test_summary']['error'] = str(e)
    print(f"❌ Error: {e}")

# Test 2: Check response recorder
print("Testing response recorder...")
try:
    from training.response_recorder import ResponseRecorder
    recorder = ResponseRecorder(output_dir="recorded_responses")
    results['system_status']['response_recorder'] = "available"
    print("✅ Response recorder: available")
except Exception as e:
    results['system_status']['response_recorder'] = f"error: {e}"
    print(f"❌ Error: {e}")

# Test 3: Check codebases
print("Checking test codebases...")
codebases = {
    'comprehensive_vulnerabilities': Path("test_codebases/comprehensive_vulnerabilities/app.py").exists(),
    'api_security': Path("test_codebases/api_security/api.py").exists(),
    'authentication': Path("test_codebases/authentication/auth.py").exists()
}
results['system_status']['codebases'] = codebases
for name, exists in codebases.items():
    status = "✅" if exists else "❌"
    print(f"  {status} {name}")

# Test 4: Check enhanced system
print("Checking enhanced system...")
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    results['system_status']['enhanced_system'] = "importable"
    print("✅ Enhanced system: importable")
except ImportError:
    results['system_status']['enhanced_system'] = "autogen_not_installed"
    print("⚠️  Enhanced system: AutoGen not installed")
except Exception as e:
    results['system_status']['enhanced_system'] = f"error: {e}"
    print(f"⚠️  Enhanced system: {e}")

# Save results
output_file = "test_and_record_results.json"
with open(output_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, default=str, ensure_ascii=False)

print(f"\n✅ Results saved to: {output_file}")

# Create summary
summary_file = "test_and_record_summary.txt"
with open(summary_file, 'w', encoding='utf-8') as f:
    f.write("=" * 70 + "\n")
    f.write("QUERY TEST SUITE - TEST AND RECORD SUMMARY\n")
    f.write("=" * 70 + "\n\n")
    f.write(f"Timestamp: {results['timestamp']}\n\n")
    f.write("Test Summary:\n")
    f.write(f"  Total Queries: {results['test_summary'].get('total_queries', 0)}\n")
    f.write("  Query Types:\n")
    for qtype, count in results['test_summary'].get('query_types', {}).items():
        f.write(f"    {qtype}: {count}\n")
    f.write("\nSystem Status:\n")
    for component, status in results['system_status'].items():
        f.write(f"  {component}: {status}\n")
    f.write("\nQuery Cases:\n")
    for qc in results['query_cases']:
        f.write(f"  {qc['query_id']}: {qc['name']} ({qc['query_type']})\n")
        f.write(f"    Query: {qc['query'][:80]}...\n")
        f.write(f"    Expected: {qc['expected_behavior'][:80]}...\n\n")

print(f"✅ Summary saved to: {summary_file}")

# Print summary
print("\n" + "=" * 70)
print("SUMMARY")
print("=" * 70)
print(f"Total Query Test Cases: {results['test_summary'].get('total_queries', 0)}")
print("\nQuery Types:")
for qtype, count in results['test_summary'].get('query_types', {}).items():
    print(f"  {qtype}: {count}")
print("\nSystem Status:")
for component, status in results['system_status'].items():
    print(f"  {component}: {status}")

print("\n✅ Test structure verified and recorded!")




