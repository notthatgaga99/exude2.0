"""Simple LLM test that writes to a file"""
import sys
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

result_file = Path(__file__).parent / "simple_test_result.txt"

with open(result_file, 'w', encoding='utf-8') as f:
    f.write("=" * 70 + "\n")
    f.write("SIMPLE LLM TEST\n")
    f.write("=" * 70 + "\n\n")
    
    try:
        f.write("Step 1: Loading query test suite...\n")
        f.flush()
        from training.query_test_suite import QueryTestSuite
        suite = QueryTestSuite()
        f.write(f"✅ Loaded {len(suite.query_cases)} test cases\n\n")
        
        f.write("Step 2: Testing LLM connection...\n")
        f.flush()
        try:
            from shared.llm.eli_client import get_eli_client
            from shared.config import get_config
            config = get_config()
            eli = get_eli_client(config)
            f.write(f"✅ ELI client created\n")
            f.write(f"   Model: {eli.model}\n")
            f.write(f"   Auth: {eli.auth_method}\n\n")
            
            f.write("Step 3: Making test API call...\n")
            f.flush()
            import time
            start = time.time()
            response = eli.generate_text("Say hello in one word", max_tokens=5)
            elapsed = time.time() - start
            f.write(f"✅ Got response in {elapsed:.2f}s\n")
            f.write(f"   Response: {response}\n\n")
            
            f.write("Step 4: Running one query test...\n")
            f.flush()
            test_query = suite.query_cases[0]
            f.write(f"   Query ID: {test_query.query_id}\n")
            f.write(f"   Type: {test_query.query_type}\n")
            f.write(f"   Query: {test_query.query[:80]}...\n")
            f.write("   (Full query test requires AutoGen system)\n\n")
            
        except Exception as e:
            f.write(f"❌ Error: {e}\n")
            import traceback
            f.write(traceback.format_exc() + "\n")
        
        f.write("=" * 70 + "\n")
        f.write("TEST COMPLETE\n")
        f.write("=" * 70 + "\n")
        
    except Exception as e:
        f.write(f"❌ Fatal error: {e}\n")
        import traceback
        f.write(traceback.format_exc() + "\n")

print(f"Test complete! Results in: {result_file}")


