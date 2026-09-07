"""Get one sample response to verify it's working"""
import sys
import json
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

output_file = Path(__file__).parent / "sample_response.json"

print("Testing LLM connection and getting one sample response...")
print()

try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    from training.query_test_suite import QueryTestSuite
    
    # Load config and create client
    config = get_config()
    eli = get_eli_client(config)
    print(f"✅ ELI client created: {eli.model}")
    
    # Load test suite
    suite = QueryTestSuite()
    print(f"✅ Loaded {len(suite.query_cases)} test cases")
    
    # Get first query
    first_query = suite.query_cases[0]
    print()
    print(f"Testing Query: {first_query.query_id}")
    print(f"Type: {first_query.query_type}")
    print(f"Query: {first_query.query}")
    print()
    print("Calling LLM (this takes 10-15 seconds)...")
    
    # Make API call
    start = time.time()
    response = eli.generate_text(
        prompt=first_query.query,
        system_prompt=f"You are a security analyst. {first_query.expected_behavior}",
        temperature=0.1,
        max_tokens=1024
    )
    elapsed = time.time() - start
    
    print()
    print("=" * 70)
    print("✅ SUCCESS - GOT RESPONSE!")
    print("=" * 70)
    print(f"Response time: {elapsed:.1f} seconds")
    print(f"Response length: {len(response)} characters")
    print()
    print("Response preview:")
    print("-" * 70)
    print(response[:500])
    if len(response) > 500:
        print("...")
    print("-" * 70)
    
    # Save to file
    result = {
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'query_id': first_query.query_id,
        'query_type': first_query.query_type,
        'query': first_query.query,
        'response': response,
        'response_time': elapsed,
        'response_length': len(response),
        'status': 'success'
    }
    
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    
    print()
    print(f"✅ Sample response saved to: {output_file}")
    print()
    print("✅ LLM is working! Ready to run all 26 queries.")
    
except Exception as e:
    print()
    print("=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
    
    # Save error
    error_result = {
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'status': 'error',
        'error': str(e)
    }
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(error_result, f, indent=2, ensure_ascii=False)





