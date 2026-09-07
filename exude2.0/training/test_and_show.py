"""Simple test that definitely shows output"""
import sys
import traceback
from pathlib import Path

# Force output
sys.stdout.reconfigure(line_buffering=True)
sys.stderr.reconfigure(line_buffering=True)

print("=" * 70, flush=True)
print("TESTING LLM CONNECTION AND QUERIES", flush=True)
print("=" * 70, flush=True)
print(flush=True)

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    print("Step 1: Importing modules...", flush=True)
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    from training.query_test_suite import QueryTestSuite
    print("✅ Imports successful", flush=True)
    print(flush=True)
    
    print("Step 2: Loading configuration...", flush=True)
    config = get_config()
    eli = get_eli_client(config)
    print(f"✅ ELI client created: {eli.model}", flush=True)
    print(f"✅ Endpoint: {eli.ELI_API_URL}/api/v1/llm/generate", flush=True)
    print(flush=True)
    
    print("Step 3: Testing connection...", flush=True)
    models = eli.list_models()
    print(f"✅ Connection works! Got {len(models)} models", flush=True)
    for m in models[:3]:
        print(f"   - {m.get('id', 'unknown')}", flush=True)
    print(flush=True)
    
    print("Step 4: Loading query test suite...", flush=True)
    suite = QueryTestSuite()
    print(f"✅ Loaded {len(suite.query_cases)} query test cases", flush=True)
    print(flush=True)
    
    print("Step 5: Testing one query (this takes 10-15 seconds)...", flush=True)
    first_query = suite.query_cases[0]
    print(f"Query ID: {first_query.query_id}", flush=True)
    print(f"Query: {first_query.query[:100]}...", flush=True)
    print(flush=True)
    
    import time
    start = time.time()
    response = eli.generate_text(
        prompt=first_query.query,
        system_prompt=f"You are a security analyst. {first_query.expected_behavior}",
        temperature=0.1,
        max_tokens=512
    )
    elapsed = time.time() - start
    
    print(flush=True)
    print("=" * 70, flush=True)
    print("✅ SUCCESS - GOT RESPONSE!", flush=True)
    print("=" * 70, flush=True)
    print(f"Response time: {elapsed:.1f} seconds", flush=True)
    print(f"Response length: {len(response)} characters", flush=True)
    print(flush=True)
    print("Response preview:", flush=True)
    print("-" * 70, flush=True)
    print(response[:400], flush=True)
    if len(response) > 400:
        print("...", flush=True)
    print("-" * 70, flush=True)
    print(flush=True)
    
    print("=" * 70, flush=True)
    print("✅ EVERYTHING WORKS!", flush=True)
    print("=" * 70, flush=True)
    print(f"✅ LLM connection: WORKING", flush=True)
    print(f"✅ Endpoint: CORRECT (/api/v1/llm/generate)", flush=True)
    print(f"✅ Query execution: WORKING", flush=True)
    print(f"✅ Ready to run all 26 queries!", flush=True)
    print(flush=True)
    
except Exception as e:
    print(flush=True)
    print("=" * 70, flush=True)
    print("❌ ERROR OCCURRED", flush=True)
    print("=" * 70, flush=True)
    print(f"Error: {e}", flush=True)
    print(flush=True)
    print("Full traceback:", flush=True)
    traceback.print_exc()
    sys.exit(1)




