"""Quick test to get sample responses"""
import sys
import json
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("QUICK SAMPLE RESPONSE TEST")
print("=" * 70)
print()

# Test 1: Verify LLM connection
print("1. Testing LLM connection...")
try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    print(f"   ✅ Client created: {eli.model}")
    
    # Test connection
    models = eli.list_models()
    print(f"   ✅ Connection works! Got {len(models)} models")
    
except Exception as e:
    print(f"   ❌ Connection failed: {e}")
    sys.exit(1)

print()

# Test 2: Get sample responses from first 3 queries
print("2. Getting sample responses from first 3 queries...")
print()

try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    
    sample_queries = suite.query_cases[:3]
    
    results = []
    
    for i, query_case in enumerate(sample_queries, 1):
        print(f"   Query {i}/3: {query_case.query_id}")
        print(f"   Type: {query_case.query_type}")
        print(f"   Query: {query_case.query[:100]}...")
        print("   Calling LLM...")
        
        start = time.time()
        try:
            response = eli.generate_text(
                prompt=query_case.query,
                system_prompt=f"You are a security analyst. {query_case.expected_behavior}",
                temperature=0.1,
                max_tokens=1024
            )
            elapsed = time.time() - start
            
            print(f"   ✅ Got response ({elapsed:.1f}s)")
            print(f"   Response length: {len(response)} chars")
            print(f"   Preview: {response[:200]}...")
            
            results.append({
                'query_id': query_case.query_id,
                'query_type': query_case.query_type,
                'query': query_case.query,
                'response': response,
                'response_time': elapsed,
                'response_length': len(response),
                'status': 'success'
            })
            
        except Exception as e:
            print(f"   ❌ Error: {e}")
            results.append({
                'query_id': query_case.query_id,
                'query_type': query_case.query_type,
                'query': query_case.query,
                'error': str(e),
                'status': 'error'
            })
        
        print()
    
    # Save sample results
    output_file = "sample_responses.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump({
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'total_tested': len(results),
            'successful': sum(1 for r in results if r.get('status') == 'success'),
            'samples': results
        }, f, indent=2, ensure_ascii=False)
    
    print("=" * 70)
    print("SAMPLE RESPONSES SAVED")
    print("=" * 70)
    print(f"File: {output_file}")
    print(f"Tested: {len(results)} queries")
    print(f"Successful: {sum(1 for r in results if r.get('status') == 'success')}")
    print()
    print("✅ LLM is working! Ready to run all 26 queries.")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()





