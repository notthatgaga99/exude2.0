"""
Direct API call - bypass everything, just call ELI
"""

import sys
import time
import json
from pathlib import Path

# Add to path
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("Starting direct API test...")
print(f"Base path: {base}")
print()

# Import and test
try:
    print("1. Importing config...")
    from shared.config import get_config
    config = get_config()
    print("   ✅ Config imported")
    
    print("2. Getting ELI config...")
    eli_config = config.get_section("eli")
    print(f"   ✅ ELI config: Model={eli_config.get('model')}, API Key={'SET' if eli_config.get('api_key') else 'NOT SET'}")
    
    print("3. Importing ELI client...")
    from shared.llm.eli_client import get_eli_client
    print("   ✅ ELI client imported")
    
    print("4. Creating ELI client instance...")
    eli = get_eli_client(config)
    print(f"   ✅ ELI client created: {eli.model}")
    
    print("5. Making API call (this takes 5-15 seconds)...")
    start = time.time()
    
    response = eli.generate_text(
        prompt="Respond with only: 'API test successful'",
        temperature=0.1,
        max_tokens=10
    )
    
    elapsed = time.time() - start
    
    print()
    print("=" * 70)
    print("✅ SUCCESS - GOT LLM RESPONSE!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Response time: {elapsed:.2f} seconds")
    print()
    
    # Save
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model
    }
    
    result_file = base / "training" / "api_success.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"✅ Result saved to: {result_file}")
    
except Exception as e:
    print()
    print("=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    print()
    import traceback
    traceback.print_exc()
    
    # Save error
    result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc()
    }
    result_file = base / "training" / "api_error.json"
    result_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"Error saved to: {result_file}")

print()
print("Done!")




