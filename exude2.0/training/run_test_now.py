"""Run test and write results to file immediately"""
import sys
import traceback
import json
import time
from pathlib import Path
from datetime import datetime

# Output file
result_file = Path(__file__).parent / "test_result_now.json"
log_file = Path(__file__).parent / "test_result_now.txt"

def write_result(data):
    """Write result immediately"""
    with open(result_file, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, default=str, ensure_ascii=False)

def log(msg):
    """Write to log file"""
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

# Clear log
log_file.write_text("", encoding='utf-8')

result = {
    'timestamp': datetime.now().isoformat(),
    'status': 'running',
    'steps': []
}

log("=" * 70)
log("RUNNING TEST")
log("=" * 70)
log("")

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    log("Step 1: Importing modules...")
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    from training.query_test_suite import QueryTestSuite
    result['steps'].append({'step': 1, 'status': 'success', 'message': 'Imports successful'})
    log("✅ Imports successful")
    log("")
    
    log("Step 2: Loading configuration...")
    config = get_config()
    eli = get_eli_client(config)
    result['steps'].append({'step': 2, 'status': 'success', 'message': f'ELI client created: {eli.model}'})
    log(f"✅ ELI client created: {eli.model}")
    log(f"✅ Endpoint: {eli.ELI_API_URL}/api/v1/llm/generate")
    log("")
    
    log("Step 3: Testing connection...")
    models = eli.list_models()
    result['steps'].append({'step': 3, 'status': 'success', 'message': f'Got {len(models)} models'})
    log(f"✅ Connection works! Got {len(models)} models")
    for m in models[:3]:
        log(f"   - {m.get('id', 'unknown')}")
    log("")
    
    log("Step 4: Loading query test suite...")
    suite = QueryTestSuite()
    result['steps'].append({'step': 4, 'status': 'success', 'message': f'Loaded {len(suite.query_cases)} queries'})
    log(f"✅ Loaded {len(suite.query_cases)} query test cases")
    log("")
    
    log("Step 5: Testing one query (this takes 10-15 seconds)...")
    first_query = suite.query_cases[0]
    log(f"Query ID: {first_query.query_id}")
    log(f"Query: {first_query.query[:100]}...")
    log("")
    
    start = time.time()
    response = eli.generate_text(
        prompt=first_query.query,
        system_prompt=f"You are a security analyst. {first_query.expected_behavior}",
        temperature=0.1,
        max_tokens=512
    )
    elapsed = time.time() - start
    
    log("")
    log("=" * 70)
    log("✅ SUCCESS - GOT RESPONSE!")
    log("=" * 70)
    log(f"Response time: {elapsed:.1f} seconds")
    log(f"Response length: {len(response)} characters")
    log("")
    log("Response preview:")
    log("-" * 70)
    log(response[:500])
    if len(response) > 500:
        log("...")
    log("-" * 70)
    
    result['status'] = 'success'
    result['response_time'] = elapsed
    result['response_length'] = len(response)
    result['response_preview'] = response[:500]
    result['steps'].append({'step': 5, 'status': 'success', 'message': 'Query executed successfully'})
    
    log("")
    log("=" * 70)
    log("✅ EVERYTHING WORKS!")
    log("=" * 70)
    log("✅ LLM connection: WORKING")
    log("✅ Endpoint: CORRECT")
    log("✅ Query execution: WORKING")
    log("✅ Ready to run all 26 queries!")
    
    write_result(result)
    
except Exception as e:
    log("")
    log("=" * 70)
    log("❌ ERROR OCCURRED")
    log("=" * 70)
    log(f"Error: {e}")
    log("")
    log("Full traceback:")
    log(traceback.format_exc())
    
    result['status'] = 'error'
    result['error'] = str(e)
    result['traceback'] = traceback.format_exc()
    write_result(result)
    
    sys.exit(1)

log("")
log("Results saved to:")
log(f"  - {result_file}")
log(f"  - {log_file}")




