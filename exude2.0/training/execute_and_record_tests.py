"""
Execute query tests and record all responses
Works even if AutoGen is not installed - records test structure
"""

import sys
import json
import logging
from pathlib import Path
from datetime import datetime
from collections import Counter

# Setup
sys.path.insert(0, str(Path(__file__).parent.parent))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create results structure
results = {
    'execution_timestamp': datetime.now().isoformat(),
    'test_structure': {},
    'query_responses': [],
    'summary': {},
    'system_status': {}
}

print("=" * 70)
print("EXECUTING QUERY TESTS AND RECORDING RESPONSES")
print("=" * 70)
print()

# Step 1: Load query test suite
print("Step 1: Loading query test suite...")
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    results['test_structure']['total_queries'] = len(suite.query_cases)
    results['test_structure']['query_types'] = dict(Counter(qc.query_type for qc in suite.query_cases))
    print(f"✅ Loaded {len(suite.query_cases)} query test cases")
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Step 2: Initialize response recorder
print("Step 2: Initializing response recorder...")
try:
    from training.response_recorder import ResponseRecorder
    recorder = ResponseRecorder(output_dir="recorded_responses")
    print("✅ Response recorder initialized")
except Exception as e:
    print(f"❌ Error: {e}")
    sys.exit(1)

# Step 3: Check system availability
print("Step 3: Checking system availability...")
system_available = False
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    system = EnhancedAutoGenSecuritySystem()
    system_available = True
    results['system_status']['enhanced_system'] = "available"
    print("✅ Enhanced AutoGen System available")
except ImportError:
    results['system_status']['enhanced_system'] = "autogen_not_installed"
    print("⚠️  AutoGen not installed - will record test structure only")
except Exception as e:
    results['system_status']['enhanced_system'] = f"error: {str(e)}"
    print(f"⚠️  System initialization issue: {e}")
    print("   Will record test structure but cannot execute queries")

print()

# Step 4: Execute tests
print("=" * 70)
print("EXECUTING QUERY TESTS")
print("=" * 70)
print()

import time

for i, query_case in enumerate(suite.query_cases, 1):
    print(f"Test {i}/{len(suite.query_cases)}: {query_case.query_id} ({query_case.query_type})")
    
    start_time = time.time()
    
    if not system_available:
        # Record test case structure without execution
        response_text = f"""Test case recorded but not executed.

Query Type: {query_case.query_type}
Expected Behavior: {query_case.expected_behavior}
Category: {query_case.category}

To execute this test:
1. Install AutoGen: pip install pyautogen
2. Configure ELI API credentials in shared/config/config.yaml
3. Run this script again

Query Details:
{query_case.query}"""
        
        status = "skipped"
        response_time = 0.0
        findings_count = 0
        error_message = "System not available"
    else:
        # Execute actual test
        try:
            result = suite.run_query_test(query_case, system)
            response_text = result.response
            status = result.status
            response_time = result.response_time
            findings_count = result.findings_count
            error_message = result.error_message if hasattr(result, 'error_message') else None
        except Exception as e:
            response_text = f"Error executing test: {str(e)}"
            status = "error"
            response_time = time.time() - start_time
            findings_count = 0
            error_message = str(e)
            logger.error(f"Error in test {query_case.query_id}: {e}")
    
    # Record response
    try:
        recorded = recorder.record_response(
            query_id=query_case.query_id,
            query=query_case.query,
            query_type=query_case.query_type,
            query_category=query_case.category,
            expected_behavior=query_case.expected_behavior,
            response_text=response_text,
            status=status,
            response_time=response_time,
            error_message=error_message,
            findings_count=findings_count,
            codebase_path=query_case.codebase_path
        )
        
        # Store in results
        results['query_responses'].append({
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'status': status,
            'quality_score': recorded.response_quality_score,
            'handled_gracefully': recorded.handled_gracefully,
            'response_length': len(response_text),
            'findings_count': findings_count,
            'response_time': response_time
        })
        
        status_icon = "✅" if status == "success" else "⚠️" if status == "skipped" else "❌"
        print(f"  {status_icon} Status: {status.upper()}")
        print(f"     Quality: {recorded.response_quality_score:.2f}")
        print(f"     Graceful: {'Yes' if recorded.handled_gracefully else 'No'}")
        print(f"     Response: {len(response_text)} chars")
        
    except Exception as e:
        print(f"  ❌ Error recording: {e}")
        logger.error(f"Error recording response for {query_case.query_id}: {e}")
    
    print()

# Step 5: Generate reports
print("=" * 70)
print("GENERATING REPORTS")
print("=" * 70)
print()

try:
    json_file = recorder.save_all_responses()
    print(f"✅ JSON report: {json_file}")
    results['summary']['json_report'] = json_file
except Exception as e:
    print(f"❌ Error saving JSON: {e}")

try:
    md_file = recorder.generate_markdown_report()
    print(f"✅ Markdown report: {md_file}")
    results['summary']['markdown_report'] = md_file
except Exception as e:
    print(f"❌ Error generating markdown: {e}")

# Step 6: Calculate summary
print()
print("=" * 70)
print("EXECUTION SUMMARY")
print("=" * 70)

if results['query_responses']:
    total = len(results['query_responses'])
    success = sum(1 for r in results['query_responses'] if r['status'] == 'success')
    skipped = sum(1 for r in results['query_responses'] if r['status'] == 'skipped')
    errors = sum(1 for r in results['query_responses'] if r['status'] == 'error')
    
    avg_quality = sum(r['quality_score'] for r in results['query_responses']) / total if total > 0 else 0
    graceful = sum(1 for r in results['query_responses'] if r['handled_gracefully']) / total if total > 0 else 0
    
    print(f"Total Queries: {total}")
    print(f"Successful: {success} ✅")
    print(f"Skipped: {skipped} ⚠️")
    print(f"Errors: {errors} ❌")
    print(f"Average Quality Score: {avg_quality:.2f}")
    print(f"Graceful Handling Rate: {graceful:.1%}")
    print()
    
    # By query type
    by_type = {}
    for r in results['query_responses']:
        qtype = r['query_type']
        if qtype not in by_type:
            by_type[qtype] = {'total': 0, 'success': 0, 'avg_quality': 0.0}
        by_type[qtype]['total'] += 1
        if r['status'] == 'success':
            by_type[qtype]['success'] += 1
        by_type[qtype]['avg_quality'] += r['quality_score']
    
    print("By Query Type:")
    for qtype, stats in by_type.items():
        avg_q = stats['avg_quality'] / stats['total'] if stats['total'] > 0 else 0
        success_rate = stats['success'] / stats['total'] if stats['total'] > 0 else 0
        print(f"  {qtype}:")
        print(f"    Total: {stats['total']}")
        print(f"    Success: {stats['success']} ({success_rate:.1%})")
        print(f"    Avg Quality: {avg_q:.2f}")
    
    results['summary']['total_queries'] = total
    results['summary']['successful'] = success
    results['summary']['skipped'] = skipped
    results['summary']['errors'] = errors
    results['summary']['average_quality'] = avg_quality
    results['summary']['graceful_handling_rate'] = graceful

# Save execution results
execution_file = "test_execution_results.json"
with open(execution_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, default=str, ensure_ascii=False)

print()
print("=" * 70)
print(f"✅ Test execution complete!")
print(f"   Execution results: {execution_file}")
print(f"   Individual responses: recorded_responses/ directory")
print(f"   All responses: recorded_responses/all_recorded_responses.json")
print(f"   Markdown report: recorded_responses/query_responses_report.md")
print("=" * 70)




