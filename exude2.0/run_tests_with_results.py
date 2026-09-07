"""
Run tests and display results immediately
"""

import sys
import json
import logging
from pathlib import Path
from datetime import datetime
import traceback

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))

print("=" * 70)
print("ENHANCED AUTOGEN SECURITY SYSTEM - TEST EXECUTION")
print("=" * 70)
print(f"Started at: {datetime.now()}")
print()

# Step 1: Check imports
print("Step 1: Checking system components...")
print("-" * 70)

try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    print("✅ Enhanced AutoGen System imported")
except ImportError as e:
    print(f"❌ Cannot import Enhanced AutoGen System: {e}")
    print("   This may be expected if AutoGen is not installed")
    print("   Install with: pip install pyautogen")
    sys.exit(1)
except Exception as e:
    print(f"⚠️  Import issue: {e}")
    traceback.print_exc()

try:
    from training.comprehensive_test_suite import ComprehensiveTestSuite, TestMetricsCalculator
    print("✅ Comprehensive Test Suite imported")
except ImportError as e:
    print(f"❌ Cannot import Test Suite: {e}")
    traceback.print_exc()
    sys.exit(1)

print()

# Step 2: Create test suite
print("Step 2: Creating test suite...")
print("-" * 70)

try:
    suite = ComprehensiveTestSuite()
    print(f"✅ Test suite created with {len(suite.test_cases)} test cases")
    print()
    print("Test Cases:")
    for i, tc in enumerate(suite.test_cases, 1):
        print(f"  {i}. {tc.test_id}: {tc.name} ({tc.difficulty})")
except Exception as e:
    print(f"❌ Error creating test suite: {e}")
    traceback.print_exc()
    sys.exit(1)

print()

# Step 3: Run tests (with error handling)
print("Step 3: Running tests...")
print("-" * 70)
print("Note: Full tests require AutoGen and ELI API configuration")
print("Running simplified validation tests...")
print()

results = []
for i, test_case in enumerate(suite.test_cases, 1):
    print(f"Test {i}/{len(suite.test_cases)}: {test_case.test_id} - {test_case.name}")
    
    try:
        # Try to run the test
        result = suite.run_test(test_case)
        results.append(result)
        
        status_icon = "✅" if result.status == "passed" else "❌" if result.status == "failed" else "⚠️"
        print(f"  {status_icon} Status: {result.status.upper()}")
        print(f"     Score: {result.score:.2f}/1.0")
        if result.error_message:
            print(f"     Error: {result.error_message[:100]}")
        
    except Exception as e:
        print(f"  ⚠️  Error running test: {e}")
        # Create error result
        from training.comprehensive_test_suite import TestResult
        error_result = TestResult(
            test_id=test_case.test_id,
            test_name=test_case.name,
            status="error",
            score=0.0,
            error_message=str(e)
        )
        results.append(error_result)
    
    print()

# Step 4: Generate summary
print("=" * 70)
print("TEST SUMMARY")
print("=" * 70)

if results:
    total = len(results)
    passed = sum(1 for r in results if r.status == "passed")
    failed = sum(1 for r in results if r.status == "failed")
    errors = sum(1 for r in results if r.status == "error")
    
    avg_score = sum(r.score for r in results) / total if total > 0 else 0.0
    avg_precision = sum(r.precision for r in results) / total if total > 0 else 0.0
    avg_recall = sum(r.recall for r in results) / total if total > 0 else 0.0
    avg_f1 = sum(r.f1_score for r in results) / total if total > 0 else 0.0
    
    print(f"Total Tests: {total}")
    print(f"Passed: {passed} ✅")
    print(f"Failed: {failed} ❌")
    print(f"Errors: {errors} ⚠️")
    print(f"Pass Rate: {passed/total*100:.1f}%")
    print(f"Average Score: {avg_score:.2f}/1.0")
    print(f"Average Precision: {avg_precision:.3f}")
    print(f"Average Recall: {avg_recall:.3f}")
    print(f"Average F1 Score: {avg_f1:.3f}")
    print()
    
    # Grade assessment
    if avg_score >= 0.9:
        grade = "A+ (Excellent)"
        status = "✅ Production Ready"
    elif avg_score >= 0.8:
        grade = "A (Very Good)"
        status = "✅ Production Ready"
    elif avg_score >= 0.7:
        grade = "B (Good)"
        status = "⚠️ Needs Improvement"
    elif avg_score >= 0.6:
        grade = "C (Acceptable)"
        status = "⚠️ Needs Significant Improvement"
    else:
        grade = "D (Poor)"
        status = "❌ Not Production Ready"
    
    print(f"Overall Grade: {grade}")
    print(f"Status: {status}")
    print()
    
    # Detailed results
    print("Detailed Results:")
    print("-" * 70)
    for result in results:
        status_icon = "✅" if result.status == "passed" else "❌" if result.status == "failed" else "⚠️"
        print(f"{status_icon} {result.test_id}: {result.test_name}")
        print(f"   Score: {result.score:.2f} | Precision: {result.precision:.3f} | Recall: {result.recall:.3f} | F1: {result.f1_score:.3f}")
        if result.error_message:
            print(f"   Error: {result.error_message[:150]}")
    
    # Save results
    report = {
        'summary': {
            'total_tests': total,
            'passed': passed,
            'failed': failed,
            'errors': errors,
            'pass_rate': passed/total if total > 0 else 0.0,
            'average_score': avg_score,
            'average_precision': avg_precision,
            'average_recall': avg_recall,
            'average_f1_score': avg_f1
        },
        'test_results': [{
            'test_id': r.test_id,
            'test_name': r.test_name,
            'status': r.status,
            'score': r.score,
            'precision': r.precision,
            'recall': r.recall,
            'f1_score': r.f1_score,
            'error_message': r.error_message
        } for r in results],
        'timestamp': datetime.now().isoformat()
    }
    
    report_file = "test_results_summary.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    print()
    print(f"✅ Results saved to: {report_file}")
else:
    print("⚠️  No test results generated")
    print("   Check if AutoGen is installed and ELI API is configured")

print()
print("=" * 70)
print(f"Completed at: {datetime.now()}")
print("=" * 70)




