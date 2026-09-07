"""
Run API test and show result immediately
"""

import sys
import time
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("=" * 70)
print("ELI API TEST - Getting Response NOW")
print("API Docs: https://llm.example.invalid/eli_docs#auth")
print("=" * 70)
print()

try:
    print("Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    print(f"✅ Config: Model={eli_config.get('model')}, API Key={'SET' if eli_config.get('api_key') else 'NOT SET'}")
    
    print("\nCreating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"✅ Client: {eli.model}, Auth={eli.auth_method}")
    print(f"   URL: {eli.ELI_API_URL}")
    
    print("\nMaking API call (5-15 seconds)...")
    start = time.time()
    
    response = eli.generate_text(
        prompt="Say exactly: 'ELI API working'",
        temperature=0.1,
        max_tokens=15
    )
    
    elapsed = time.time() - start
    
    print("\n" + "=" * 70)
    print("✅ SUCCESS - GOT LLM RESPONSE!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Time: {elapsed:.2f} seconds")
    print()
    
    stats = eli.get_timing_stats()
    print("Timing:")
    print(f"  Calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        print(f"  Avg: {stats.get('avg_total_time', 0):.2f}s")
    
    # Save
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model
    }
    
    result_file = Path(__file__).parent / "api_success_result.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"\n✅ Saved to: {result_file}")
    
except Exception as e:
    print("\n" + "=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
    
    result = {
        "status": "error",
        "error": str(e)
    }
    result_file = Path(__file__).parent / "api_error_result.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')

print("\n" + "=" * 70)
print("DONE")
print("=" * 70)




