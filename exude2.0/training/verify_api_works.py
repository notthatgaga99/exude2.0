"""
Verify API works - MUST get at least one response
"""

import sys
from pathlib import Path
import time
import json

sys.path.insert(0, str(Path(__file__).parent.parent))

results = {
    "status": "running",
    "config_loaded": False,
    "client_initialized": False,
    "api_call_successful": False,
    "response": None,
    "response_time": None,
    "error": None
}

print("=" * 70)
print("VERIFYING API CONNECTION - MUST GET RESPONSE")
print("=" * 70)
print()

# Step 1: Load config
print("Step 1: Loading configuration...")
try:
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    results["config_loaded"] = True
    print("✅ Config loaded")
    print(f"   Model: {eli_config.get('model', 'N/A')}")
    print(f"   API Key: {'Set' if eli_config.get('api_key') else 'NOT SET'}")
    print(f"   CF Access ID: {'Set' if eli_config.get('cf_access_client_id') else 'NOT SET'}")
    print()
except Exception as e:
    results["error"] = f"Config error: {e}"
    print(f"❌ Config error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Step 2: Initialize client
print("Step 2: Initializing ELI client...")
try:
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    results["client_initialized"] = True
    print("✅ ELI client initialized")
    print(f"   Model: {eli.model}")
    print(f"   Auth method: {eli.auth_method}")
    print()
except Exception as e:
    results["error"] = f"Client init error: {e}"
    print(f"❌ Client init error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Step 3: Make API call - THIS IS THE CRITICAL TEST
print("Step 3: Making API call...")
print("   This MUST work - we need at least one response!")
print()

start_time = time.time()

try:
    response = eli.generate_text(
        prompt="Say 'API test successful' and nothing else.",
        temperature=0.1,
        max_tokens=20
    )
    
    elapsed = time.time() - start_time
    
    results["api_call_successful"] = True
    results["response"] = response
    results["response_time"] = elapsed
    results["status"] = "success"
    
    print("=" * 70)
    print("✅ API CALL SUCCESSFUL!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Response time: {elapsed:.2f} seconds")
    print()
    
    # Get timing stats
    stats = eli.get_timing_stats()
    print("Timing Statistics:")
    print(f"   Total calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        print(f"   Avg request time: {stats.get('avg_request_time', 0):.2f}s")
        print(f"   Avg total time: {stats.get('avg_total_time', 0):.2f}s")
        print(f"   Min time: {stats.get('min_total_time', 0):.2f}s")
        print(f"   Max time: {stats.get('max_total_time', 0):.2f}s")
    
    print()
    print("=" * 70)
    print("✅ API VERIFIED - READY FOR FULL TESTS")
    print("=" * 70)
    
except Exception as e:
    elapsed = time.time() - start_time
    results["error"] = str(e)
    results["status"] = "failed"
    results["response_time"] = elapsed
    
    print("=" * 70)
    print("❌ API CALL FAILED")
    print("=" * 70)
    print(f"Error: {e}")
    print(f"Time before failure: {elapsed:.2f} seconds")
    print()
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Save results
results_file = Path("api_verification_result.json")
results_file.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding='utf-8')
print(f"\nResults saved to: {results_file}")




