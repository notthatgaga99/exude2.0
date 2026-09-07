"""Simple script to run all 26 queries - writes to console and file"""
import sys
import json
import time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

# Output files
log_file = Path(__file__).parent / "queries_log.txt"
results_file = Path(__file__).parent / "queries_results.json"

def log(msg):
    """Write to both console and file"""
    print(msg)
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

# Clear log
log_file.write_text("", encoding='utf-8')

log("=" * 70)
log("RUNNING ALL 26 QUERIES")
log("=" * 70)
log(f"Start time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
log("")

# Initialize
try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    from training.query_test_suite import QueryTestSuite
    
    log("Loading configuration...")
    config = get_config()
    eli = get_eli_client(config)
    log(f"✅ ELI client: {eli.model}")
    
    log("Loading query test suite...")
    suite = QueryTestSuite()
    log(f"✅ Loaded {len(suite.query_cases)} queries")
    log("")
    
    # Test connection
    log("Testing LLM connection...")
    models = eli.list_models()
    log(f"✅ Got {len(models)} models - Connection works!")
    log("")
    
except Exception as e:
    log(f"❌ Initialization failed: {e}")
    import traceback
    log(traceback.format_exc())
    sys.exit(1)

# Run queries
log("=" * 70)
log("EXECUTING QUERIES")
log("=" * 70)
log("")

results = {
    'start_time': datetime.now().isoformat(),
    'queries': []
}

start_total = time.time()

for i, query_case in enumerate(suite.query_cases, 1):
    log(f"[{i}/26] {query_case.query_id} ({query_case.query_type})")
    log(f"Query: {query_case.query[:100]}...")
    
    query_start = time.time()
    
    try:
        log("Calling LLM...")
        response = eli.generate_text(
            prompt=query_case.query,
            system_prompt=f"You are a security analyst. {query_case.expected_behavior}",
            temperature=0.1,
            max_tokens=2048
        )
        
        elapsed = time.time() - query_start
        
        log(f"✅ Success - {elapsed:.1f}s - {len(response)} chars")
        log(f"Preview: {response[:150]}...")
        
        results['queries'].append({
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'status': 'success',
            'response_time': elapsed,
            'response_length': len(response),
            'response_preview': response[:300],
            'full_response': response  # Save full response
        })
        
    except Exception as e:
        elapsed = time.time() - query_start
        log(f"❌ Error - {elapsed:.1f}s - {str(e)}")
        
        results['queries'].append({
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'status': 'error',
            'error': str(e),
            'response_time': elapsed,
            'error_details': str(e)[:500]  # Save error details
        })
    
    log("")

total_time = time.time() - start_total

# Summary
log("=" * 70)
log("SUMMARY")
log("=" * 70)
log("")

total = len(results['queries'])
success = sum(1 for q in results['queries'] if q.get('status') == 'success')
errors = sum(1 for q in results['queries'] if q.get('status') == 'error')
avg_time = sum(q.get('response_time', 0) for q in results['queries']) / total if total > 0 else 0

log(f"Total: {total}")
log(f"Success: {success} ({success/total*100:.1f}%)")
log(f"Errors: {errors} ({errors/total*100:.1f}%)")
log(f"Avg time: {avg_time:.1f}s")
log(f"Total time: {total_time/60:.1f} minutes")
log("")

# Readiness
if success >= total * 0.8:
    log("✅ PRODUCT IS READY TO MOVE AHEAD!")
    readiness = "READY"
elif success >= total * 0.6:
    log("⚠️  PRODUCT NEEDS MINOR IMPROVEMENTS")
    readiness = "NEEDS_IMPROVEMENT"
else:
    log("❌ PRODUCT NEEDS SIGNIFICANT WORK")
    readiness = "NOT_READY"

results['end_time'] = datetime.now().isoformat()
results['total_time'] = total_time
results['summary'] = {
    'total': total,
    'success': success,
    'errors': errors,
    'success_rate': success / total if total > 0 else 0,
    'avg_response_time': avg_time
}
results['readiness'] = readiness

# Save results
with open(results_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, ensure_ascii=False)

log("")
log("=" * 70)
log(f"Results saved to: {results_file}")
log(f"Log saved to: {log_file}")
log("=" * 70)


