"""Quick LLM connection test - runs immediately"""
import sys
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("=" * 70)
print("QUICK LLM CONNECTION TEST")
print("=" * 70)
print()

try:
    # Step 1: Load config
    print("Step 1: Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    print(f"✅ Config loaded")
    print(f"   Model: {eli_config.get('model')}")
    print(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    print()
    
    # Step 2: Create ELI client
    print("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"✅ ELI client created")
    print(f"   Model: {eli.model}")
    print(f"   Auth: {eli.auth_method}")
    print(f"   URL: {eli.ELI_API_URL}")
    print()
    
    # Step 3: Test list models (quick check)
    print("Step 3: Testing model listing (quick check)...")
    try:
        models = eli.list_models()
        print(f"✅ Got {len(models)} models")
        for m in models[:2]:  # Show first 2
            print(f"   - {m.get('id', 'unknown')}")
    except Exception as e:
        print(f"⚠️  Model listing failed: {e}")
    print()
    
    # Step 4: Make actual API call
    print("Step 4: Making API call to LLM...")
    print("   (This takes 5-15 seconds, please wait...)")
    sys.stdout.flush()
    
    start = time.time()
    response = eli.generate_text(
        prompt="Say hello in one word",
        temperature=0.1,
        max_tokens=5
    )
    elapsed = time.time() - start
    
    print()
    print("=" * 70)
    print("✅ SUCCESS - LLM CONNECTION WORKS!")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Time: {elapsed:.2f} seconds")
    print()
    print("✅ You can now use the LLM!")
    
except Exception as e:
    print()
    print("=" * 70)
    print("❌ ERROR - Connection Failed")
    print("=" * 70)
    print(f"Error: {e}")
    print()
    import traceback
    print("Full traceback:")
    traceback.print_exc()
    print()
    print("Possible issues:")
    print("1. API key expired or invalid")
    print("2. Cloudflare Access credentials wrong")
    print("3. Network/proxy blocking gateway")
    print("4. Gateway temporarily unavailable")
    sys.exit(1)





