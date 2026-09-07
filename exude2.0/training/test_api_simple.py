"""
Simple API test with immediate output
"""

import sys
import time
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("Starting API test...")
print(f"Base path: {base}")

try:
    print("\n1. Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    print(f"   ✅ Config: Model={eli_config.get('model')}")
    print(f"   ✅ API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    
    print("\n2. Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"   ✅ Client: {eli.model}")
    print(f"   ✅ Auth: {eli.auth_method}")
    print(f"   ✅ URL: {eli.ELI_API_URL}")
    
    print("\n3. Making API call (waiting 5-15 seconds)...")
    print("   Calling ELI gateway...")
    sys.stdout.flush()
    
    start = time.time()
    response = eli.generate_text(
        prompt="Say exactly: 'API test successful'",
        temperature=0.1,
        max_tokens=10
    )
    elapsed = time.time() - start
    
    print("\n" + "=" * 70)
    print("✅ SUCCESS - GOT LLM RESPONSE!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Time: {elapsed:.2f} seconds")
    print()
    
    # Save result
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model
    }
    
    result_file = Path(__file__).parent / "api_test_success.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"✅ Saved to: {result_file}")
    
except Exception as e:
    print("\n" + "=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    import traceback
    print("\nTraceback:")
    traceback.print_exc()
    
    # Save error
    result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc()
    }
    result_file = Path(__file__).parent / "api_test_error.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"\nError saved to: {result_file}")

print("\nDone!")




