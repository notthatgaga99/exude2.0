"""
Run LLM query tests and save all results to files
"""
import sys
import json
import time
from pathlib import Path
from datetime import datetime

# Setup paths
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output files
results_file = Path(__file__).parent / "llm_test_results.json"
log_file = Path(__file__).parent / "llm_test_log.txt"

def log(msg):
    """Write to log file"""
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(f"{datetime.now().strftime('%H:%M:%S')} - {msg}\n")
        f.flush()
    print(msg)

# Initialize
log_file.write_text("", encoding='utf-8')
results = {
    'timestamp': datetime.now().isoformat(),
    'tests_run': [],
    'summary': {}
}

log("=" * 70)
log("LLM QUERY TEST RUNNER")
log("=" * 70)
log("")

try:
    # Load test suite
    log("Loading query test suite...")
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    log(f"✅ Loaded {len(suite.query_cases)} test cases")
    log("")
    
    # Try to initialize system
    log("Initializing LLM system...")
    system = None
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        system = EnhancedAutoGenSecuritySystem()
        log("✅ System initialized - ready to query LLM")
        results['system_status'] = 'available'
    except ImportError as e:
        log(f"⚠️  AutoGen not installed: {e}")
        results['system_status'] = 'autogen_missing'
    except Exception as e:
        log(f"⚠️  System error: {e}")
        results['system_status'] = f'error: {str(e)}'
    log("")
    
    # Run first 5 queries as a test
    log("Running first 5 test queries...")
    log("")
    
    test_queries = suite.query_cases[:5]
    for i, query_case in enumerate(test_queries, 1):
        log(f"Query {i}/{len(test_queries)}: {query_case.query_id}")
        log(f"  Type: {query_case.query_type}")
        log(f"  Query: {query_case.query[:80]}...")
        
        test_result = {
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'query': query_case.query,
            'status': 'pending'
        }
        
        if system is None:
            log("  ⚠️  Skipped - system not available")
            test_result['status'] = 'skipped'
            test_result['error'] = 'System not available'
        else:
            try:
                log("  Calling LLM...")
                start = time.time()
                result = suite.run_query_test(query_case, system)
                elapsed = time.time() - start
                
                test_result['status'] = result.status
                test_result['response_time'] = elapsed
                test_result['response_length'] = len(result.response)
                test_result['findings_count'] = result.findings_count
                test_result['quality_score'] = result.response_quality_score
                test_result['handled_gracefully'] = result.handled_gracefully
                
                if result.status == 'success':
                    log(f"  ✅ Success ({elapsed:.2f}s)")
                    log(f"     Response: {len(result.response)} chars")
                    log(f"     Findings: {result.findings_count}")
                    log(f"     Quality: {result.response_quality_score:.2f}")
                else:
                    log(f"  ❌ Error: {result.error_message}")
                    test_result['error'] = result.error_message
            except Exception as e:
                log(f"  ❌ Exception: {e}")
                test_result['status'] = 'error'
                test_result['error'] = str(e)
        
        results['tests_run'].append(test_result)
        log("")
    
    # Summary
    total = len(results['tests_run'])
    success = sum(1 for t in results['tests_run'] if t['status'] == 'success')
    skipped = sum(1 for t in results['tests_run'] if t['status'] == 'skipped')
    errors = sum(1 for t in results['tests_run'] if t['status'] == 'error')
    
    results['summary'] = {
        'total': total,
        'success': success,
        'skipped': skipped,
        'errors': errors,
        'success_rate': success / total if total > 0 else 0
    }
    
    log("=" * 70)
    log("SUMMARY")
    log("=" * 70)
    log(f"Total: {total}")
    log(f"Success: {success}")
    log(f"Skipped: {skipped}")
    log(f"Errors: {errors}")
    log("")
    
    # Save results
    with open(results_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    log(f"✅ Results saved to: {results_file}")
    
except Exception as e:
    log("")
    log("=" * 70)
    log("FATAL ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    import traceback
    log(traceback.format_exc())
    results['error'] = str(e)
    results['traceback'] = traceback.format_exc()
    
    with open(results_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

log("")
log("=" * 70)
log("TEST RUN COMPLETE")
log("=" * 70)
log(f"Log file: {log_file}")
log(f"Results file: {results_file}")


