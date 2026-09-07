"""
Quick script to run comprehensive tests and generate report
"""

import sys
import logging
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)

def main():
    """Run tests and generate report"""
    print("=" * 70)
    print("ENHANCED AUTOGEN SECURITY SYSTEM - COMPREHENSIVE TESTING")
    print("=" * 70)
    print()
    
    # Check if we're in the right directory
    if not Path("training/comprehensive_test_suite.py").exists():
        print("❌ Error: comprehensive_test_suite.py not found")
        print("   Run this script from the exude2.0 directory")
        return 1
    
    # Run test suite
    print("Step 1: Running comprehensive test suite...")
    print("-" * 70)
    
    try:
        from training.comprehensive_test_suite import ComprehensiveTestSuite
        
        suite = ComprehensiveTestSuite()
        report = suite.run_all_tests()
        
        # Save JSON report
        import json
        report_file = "training/comprehensive_test_report.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        print(f"✅ Test suite completed!")
        print(f"   Report saved to: {report_file}")
        print()
        
    except Exception as e:
        print(f"❌ Error running test suite: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    # Generate markdown report
    print("Step 2: Generating markdown report...")
    print("-" * 70)
    
    try:
        from training.test_report_generator import TestReportGenerator
        
        generator = TestReportGenerator(report)
        output_file = generator.save_report("training/comprehensive_test_report.md")
        
        print(f"✅ Markdown report generated!")
        print(f"   Report saved to: {output_file}")
        print()
        
    except Exception as e:
        print(f"❌ Error generating report: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    # Print summary
    print("=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    summary = report['summary']
    print(f"Total Tests: {summary['total_tests']}")
    print(f"Passed: {summary['passed']} ✅")
    print(f"Failed: {summary['failed']} ❌")
    print(f"Errors: {summary['errors']} ⚠️")
    print(f"Pass Rate: {summary['pass_rate']:.1%}")
    print(f"Average Score: {summary['average_score']:.2f}/1.0")
    print(f"Average F1 Score: {summary['average_f1_score']:.3f}")
    print(f"Average Response Time: {summary['average_response_time']:.2f}s")
    print()
    
    # Grade assessment
    avg_score = summary['average_score']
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
    print("=" * 70)
    print("✅ Testing complete! Review reports for details.")
    print("=" * 70)
    
    return 0

if __name__ == "__main__":
    sys.exit(main())




