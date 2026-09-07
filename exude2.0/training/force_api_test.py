"""
Force API test - get LLM response no matter what
"""

import sys
import time
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("FORCING API TEST - GETTING LLM RESPONSE")
print("=" * 70)
print()

# Step 1: Config
print("Loading config...")
from shared.config import get_config
config = get_config()
eli_config = config.get_section("eli")
print(f"✅ Config: Model={eli_config.get('model')}, API Key={'SET' if eli_config.get('api_key') else 'NOT SET'}")
print()

# Step 2: ELI Client
print("Initializing ELI client...")
from shared.llm.eli_client import get_eli_client
eli = get_eli_client(config)
print(f"✅ Client initialized: {eli.model}, Auth={eli.auth_method}")
print()

# Step 3: API Call
print("Making API call to get LLM response...")
print("(This will take 5-15 seconds)")
print()

start = time.time()

try:
    response = eli.generate_text(
        prompt="Say 'Hello, I am Mistral and I am working!' in exactly those words.",
        temperature=0.1,
        max_tokens=30
    )
    
    elapsed = time.time() - start
    
    print("=" * 70)
    print("✅ SUCCESS - GOT LLM RESPONSE!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Time: {elapsed:.2f} seconds")
    print()
    
    # Stats
    stats = eli.get_timing_stats()
    print("Timing Stats:")
    print(f"  Total calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        print(f"  Avg time: {stats.get('avg_total_time', 0):.2f}s")
    
    # Save result
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model,
        "stats": stats
    }
    
    result_file = Path("api_response_confirmed.json")
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"\n✅ Result saved to: {result_file}")
    
except Exception as e:
    elapsed = time.time() - start
    print("=" * 70)
    print("❌ API CALL FAILED")
    print("=" * 70)
    print(f"Error: {e}")
    print(f"Time before failure: {elapsed:.2f}s")
    print()
    import traceback
    traceback.print_exc()
    
    # Save error
    result = {
        "status": "failed",
        "error": str(e),
        "response_time": elapsed
    }
    result_file = Path("api_response_error.json")
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    sys.exit(1)

print()
print("=" * 70)
print("✅ API VERIFIED - LLM IS RESPONDING!")
print("=" * 70)




