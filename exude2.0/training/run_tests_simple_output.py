"""
Simple test runner that writes all output to a file
"""
import sys
import time
from pathlib import Path
from datetime import datetime

# Setup
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
output_file = Path(__file__).parent / "test_run_output.txt"
output_file.write_text("", encoding='utf-8')

def log(msg):
    """Write to both file and stdout"""
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()
    print(msg)

log("=" * 70)
log("RUNNING LLM QUERY TESTS")
log(f"Started at: {datetime.now()}")
log("=" * 70)
log("")

try:
    # Load query test suite
    log("Loading query test suite...")
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    log(f"✅ Loaded {len(suite.query_cases)} query test cases")
    log("")
    
    # Show breakdown
    by_type = {}
    for qc in suite.query_cases:
        if qc.query_type not in by_type:
            by_type[qc.query_type] = []
        by_type[qc.query_type].append(qc)
    
    log("Query Test Cases by Type:")
    for qtype, cases in by_type.items():
        log(f"  {qtype}: {len(cases)} queries")
    log("")
    
    # Try to initialize system
    log("Initializing system...")
    system = None
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        system = EnhancedAutoGenSecuritySystem()
        log("✅ System initialized - will run actual LLM queries")
        log("")
    except ImportError as e:
        log(f"⚠️  AutoGen not installed: {e}")
        log("   Tests will be recorded but not executed")
        log("")
    except Exception as e:
        log(f"⚠️  System initialization issue: {e}")
        log("   Tests will be recorded but not executed")
        log("")
    
    # Run a few test queries
    log("=" * 70)
    log("RUNNING TEST QUERIES")
    log("=" * 70)
    log("")
    
    # Run first 3 queries as a sample
    test_queries = suite.query_cases[:3]
    log(f"Running {len(test_queries)} sample queries...")
    log("")
    
    for i, query_case in enumerate(test_queries, 1):
        log(f"Query {i}/{len(test_queries)}: {query_case.query_id}")
        log(f"  Type: {query_case.query_type}")
        log(f"  Query: {query_case.query[:100]}...")
        
        if system is None:
            log("  ⚠️  Skipped - system not available")
            log("")
            continue
        
        try:
            start_time = time.time()
            result = suite.run_query_test(query_case, system)
            elapsed = time.time() - start_time
            
            log(f"  ✅ Completed in {elapsed:.2f}s")
            log(f"  Status: {result.status}")
            log(f"  Response length: {len(result.response)} chars")
            log(f"  Findings: {result.findings_count}")
            log(f"  Quality score: {result.response_quality_score:.2f}")
            log("")
        except Exception as e:
            log(f"  ❌ Error: {e}")
            log("")
    
    log("=" * 70)
    log("TEST RUN COMPLETE")
    log(f"Finished at: {datetime.now()}")
    log("=" * 70)
    log("")
    log(f"✅ Output saved to: {output_file}")
    
except Exception as e:
    log("")
    log("=" * 70)
    log("❌ ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    import traceback
    log(traceback.format_exc())

print(f"\n✅ Test run complete! Check: {output_file}")


