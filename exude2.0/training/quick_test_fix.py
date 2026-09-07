"""Quick test with the fixed endpoint"""
import sys
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("=" * 70)
print("QUICK LLM TEST - WITH FIXED ENDPOINT")
print("=" * 70)
print()

try:
    print("1. Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    print(f"   ✅ Config: Model={eli_config.get('model')}")
    print()
    
    print("2. Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"   ✅ Client: {eli.model}")
    print(f"   ✅ Auth: {eli.auth_method}")
    print(f"   ✅ Endpoint: {eli.ELI_API_URL}/api/v1/llm/generate")
    print()
    
    print("3. Testing model list (quick auth check)...")
    models = eli.list_models()
    print(f"   ✅ Got {len(models)} models - Auth works!")
    print()
    
    print("4. Making API call (5-15 seconds)...")
    sys.stdout.flush()
    start = time.time()
    response = eli.generate_text("Say hello", max_tokens=5)
    elapsed = time.time() - start
    
    print()
    print("=" * 70)
    print("✅ SUCCESS!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Time: {elapsed:.2f}s")
    print()
    
except Exception as e:
    print()
    print("=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)





