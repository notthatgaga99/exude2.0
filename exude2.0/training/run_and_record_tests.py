"""
Run query tests and record all responses with file output
"""

import sys
import json
import logging
from pathlib import Path
from datetime import datetime

# Setup logging to file
log_file = "test_execution.log"
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_file, encoding='utf-8'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Create output file
output_file = open("test_execution_output.txt", "w", encoding="utf-8")

def log(msg):
    """Log to both console and file"""
    print(msg)
    output_file.write(msg + "\n")
    output_file.flush()
    logger.info(msg)

log("=" * 70)
log("COMPREHENSIVE QUERY TEST SUITE - EXECUTION AND RECORDING")
log("=" * 70)
log(f"Started at: {datetime.now()}")
log("")

# Step 1: Import and initialize
log("Step 1: Initializing components...")
log("-" * 70)

try:
    from training.query_test_suite import QueryTestSuite
    from training.response_recorder import ResponseRecorder
    log("✅ Query test suite and response recorder imported")
except ImportError as e:
    log(f"❌ Import error: {e}")
    import traceback
    log(traceback.format_exc())
    output_file.close()
    sys.exit(1)

# Create test suite
try:
    suite = QueryTestSuite()
    log(f"✅ Test suite created with {len(suite.query_cases)} query test cases")
except Exception as e:
    log(f"❌ Error creating test suite: {e}")
    import traceback
    log(traceback.format_exc())
    output_file.close()
    sys.exit(1)

# Create recorder
try:
    recorder = ResponseRecorder(output_dir="recorded_responses")
    log("✅ Response recorder initialized")
except Exception as e:
    log(f"❌ Error creating recorder: {e}")
    output_file.close()
    sys.exit(1)

log("")

# Step 2: Show query breakdown
log("Step 2: Query Test Cases")
log("-" * 70)

by_type = {}
for qc in suite.query_cases:
    if qc.query_type not in by_type:
        by_type[qc.query_type] = []
    by_type[qc.query_type].append(qc)

for qtype, cases in by_type.items():
    log(f"  {qtype}: {len(cases)} queries")
    for case in cases:
        log(f"    - {case.query_id}: {case.name}")

log("")

# Step 3: Try to initialize system
log("Step 3: System Initialization")
log("-" * 70)

system = None
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    log("Attempting to initialize Enhanced AutoGen System...")
    system = EnhancedAutoGenSecuritySystem()
    log("✅ Enhanced AutoGen System initialized")
    log(f"   Agents: {len(system.agents)}")
except ImportError as e:
    log(f"⚠️  AutoGen not available: {e}")
    log("   Install with: pip install pyautogen")
    log("   Will record test structure but cannot run actual queries")
except Exception as e:
    log(f"⚠️  System initialization issue: {e}")
    log("   This may be expected if config/credentials are missing")
    log("   Will record test structure but cannot run actual queries")

log("")

# Step 4: Run tests
log("=" * 70)
log("RUNNING QUERY TESTS")
log("=" * 70)
log("")

import time

for i, query_case in enumerate(suite.query_cases, 1):
    log(f"Test {i}/{len(suite.query_cases)}: {query_case.query_id}")
    log(f"  Type: {query_case.query_type}")
    log(f"  Query: {query_case.query[:100]}...")
    
    start_time = time.time()
    
    if system is None:
        # Record test case without running
        response_text = """System not available - test case recorded but not executed.
        
To run actual tests:
1. Install AutoGen: pip install pyautogen
2. Configure ELI API credentials in shared/config/config.yaml
3. Run this script again

Test case details:
- Query Type: """ + query_case.query_type + """
- Expected Behavior: """ + query_case.expected_behavior + """
- Category: """ + query_case.category
        
        status = "skipped"
        response_time = 0.0
        findings_count = 0
        error_message = "System not initialized"
    else:
        # Run actual test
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
            import traceback
            log(f"  Error details: {traceback.format_exc()}")
    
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
        
        log(f"  Status: {status.upper()}")
        log(f"  Quality Score: {recorded.response_quality_score:.2f}")
        log(f"  Handled Gracefully: {'Yes' if recorded.handled_gracefully else 'No'}")
        log(f"  Response Length: {len(response_text)} characters")
    except Exception as e:
        log(f"  ⚠️  Error recording response: {e}")
    
    log("")

# Step 5: Generate reports
log("=" * 70)
log("GENERATING REPORTS")
log("=" * 70)
log("")

try:
    json_file = recorder.save_all_responses()
    log(f"✅ JSON report: {json_file}")
except Exception as e:
    log(f"❌ Error saving JSON report: {e}")

try:
    md_file = recorder.generate_markdown_report()
    log(f"✅ Markdown report: {md_file}")
except Exception as e:
    log(f"❌ Error generating markdown report: {e}")

log("")

# Step 6: Summary
log("=" * 70)
log("TEST SUMMARY")
log("=" * 70)

try:
    quality_stats = recorder._calculate_quality_stats()
    log(f"Total Responses: {len(recorder.recorded_responses)}")
    log(f"Average Quality Score: {quality_stats.get('average_quality_score', 0):.2f}")
    log(f"Average Relevance: {quality_stats.get('average_relevance', 0):.2f}")
    log(f"Average Completeness: {quality_stats.get('average_completeness', 0):.2f}")
    log(f"Graceful Handling Rate: {quality_stats.get('graceful_handling_rate', 0):.1%}")
    log("")
    
    # By query type
    by_type_summary = recorder._summarize_by_type()
    log("By Query Type:")
    for qtype, count in by_type_summary.items():
        type_responses = [r for r in recorder.recorded_responses if r.query_type == qtype]
        if type_responses:
            avg_quality = sum(r.response_quality_score for r in type_responses) / len(type_responses)
            graceful = sum(1 for r in type_responses if r.handled_gracefully) / len(type_responses)
            log(f"  {qtype}: {count} queries")
            log(f"    Avg Quality: {avg_quality:.2f}")
            log(f"    Graceful Handling: {graceful:.1%}")
except Exception as e:
    log(f"⚠️  Error generating summary: {e}")

log("")
log("=" * 70)
log(f"Completed at: {datetime.now()}")
log("=" * 70)
log("")
log("✅ Test execution complete!")
log("   Check recorded_responses/ directory for all responses")
log("   Check test_execution_output.txt for this log")

output_file.close()

print("\n✅ Test execution complete! Check test_execution_output.txt for details.")




