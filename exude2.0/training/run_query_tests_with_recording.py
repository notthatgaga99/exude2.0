"""
Run Query Tests with Complete Response Recording
Integrates query test suite with response recorder
"""

import sys
import logging
from pathlib import Path
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from training.query_test_suite import QueryTestSuite
from training.response_recorder import ResponseRecorder

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def main():
    """Run query tests with complete recording"""
    
    print("=" * 70)
    print("COMPREHENSIVE QUERY TEST SUITE WITH RESPONSE RECORDING")
    print("=" * 70)
    print(f"Started at: {datetime.now()}")
    print()
    
    # Initialize components
    print("Initializing components...")
    suite = QueryTestSuite()
    recorder = ResponseRecorder(output_dir="recorded_responses")
    
    print(f"✅ Created {len(suite.query_cases)} query test cases")
    print(f"✅ Response recorder initialized")
    print()
    
    # Show query breakdown
    by_type = {}
    for qc in suite.query_cases:
        if qc.query_type not in by_type:
            by_type[qc.query_type] = []
        by_type[qc.query_type].append(qc)
    
    print("Query Test Cases:")
    for qtype, cases in by_type.items():
        print(f"  {qtype}: {len(cases)} queries")
    print()
    
    # Try to initialize system
    system = None
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        print("Attempting to initialize Enhanced AutoGen System...")
        system = EnhancedAutoGenSecuritySystem()
        print("✅ System initialized")
    except ImportError as e:
        print(f"⚠️  AutoGen not available: {e}")
        print("   Install with: pip install pyautogen")
        print("   Will record test structure but cannot run actual queries")
    except Exception as e:
        print(f"⚠️  System initialization issue: {e}")
        print("   This may be expected if config/credentials are missing")
        print("   Will record test structure but cannot run actual queries")
    print()
    
    # Run tests
    print("=" * 70)
    print("RUNNING QUERY TESTS")
    print("=" * 70)
    print()
    
    for i, query_case in enumerate(suite.query_cases, 1):
        print(f"Test {i}/{len(suite.query_cases)}: {query_case.query_id} ({query_case.query_type})")
        print(f"  Query: {query_case.query[:80]}...")
        
        if system is None:
            # Record test case without running
            response_text = "System not available - test case recorded but not executed"
            status = "skipped"
            response_time = 0.0
            findings_count = 0
        else:
            # Run actual test
            try:
                result = suite.run_query_test(query_case, system)
                response_text = result.response
                status = result.status
                response_time = result.response_time
                findings_count = result.findings_count
                error_message = result.error_message
            except Exception as e:
                response_text = f"Error: {str(e)}"
                status = "error"
                response_time = 0.0
                findings_count = 0
                error_message = str(e)
        
        # Record response
        recorded = recorder.record_response(
            query_id=query_case.query_id,
            query=query_case.query,
            query_type=query_case.query_type,
            query_category=query_case.category,
            expected_behavior=query_case.expected_behavior,
            response_text=response_text,
            status=status,
            response_time=response_time,
            error_message=error_message if 'error_message' in locals() else None,
            findings_count=findings_count,
            codebase_path=query_case.codebase_path
        )
        
        print(f"  Status: {status.upper()}")
        print(f"  Quality Score: {recorded.response_quality_score:.2f}")
        print(f"  Handled Gracefully: {'Yes' if recorded.handled_gracefully else 'No'}")
        print()
    
    # Generate reports
    print("=" * 70)
    print("GENERATING REPORTS")
    print("=" * 70)
    print()
    
    # Save all responses
    json_file = recorder.save_all_responses()
    print(f"✅ JSON report: {json_file}")
    
    # Generate markdown report
    md_file = recorder.generate_markdown_report()
    print(f"✅ Markdown report: {md_file}")
    
    # Print summary
    print()
    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)
    
    quality_stats = recorder._calculate_quality_stats()
    print(f"Total Responses: {len(recorder.recorded_responses)}")
    print(f"Average Quality Score: {quality_stats.get('average_quality_score', 0):.2f}")
    print(f"Average Relevance: {quality_stats.get('average_relevance', 0):.2f}")
    print(f"Average Completeness: {quality_stats.get('average_completeness', 0):.2f}")
    print(f"Graceful Handling Rate: {quality_stats.get('graceful_handling_rate', 0):.1%}")
    print()
    
    # By query type
    by_type_summary = recorder._summarize_by_type()
    print("By Query Type:")
    for qtype, count in by_type_summary.items():
        type_responses = [r for r in recorder.recorded_responses if r.query_type == qtype]
        if type_responses:
            avg_quality = sum(r.response_quality_score for r in type_responses) / len(type_responses)
            graceful = sum(1 for r in type_responses if r.handled_gracefully) / len(type_responses)
            print(f"  {qtype}: {count} queries, Avg Quality: {avg_quality:.2f}, Graceful: {graceful:.1%}")
    
    print()
    print("=" * 70)
    print(f"Completed at: {datetime.now()}")
    print("=" * 70)
    print()
    print("✅ All responses recorded and saved!")
    print(f"   Review: {md_file}")


if __name__ == "__main__":
    main()




