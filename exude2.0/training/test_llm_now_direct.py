"""Direct LLM test - writes to file immediately"""
import sys
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

result_file = Path(__file__).parent / "llm_test_result_now.txt"

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

# Clear file
result_file.write_text("", encoding='utf-8')

log("=" * 70)
log("LLM CONNECTION TEST - RUNNING NOW")
log("=" * 70)
log("")

try:
    log("Step 1: Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log(f"✅ Config loaded")
    log(f"   Model: {eli_config.get('model')}")
    log(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    log(f"   CF Client ID: {'SET' if eli_config.get('cf_access_client_id') else 'NOT SET'}")
    log("")
    
    log("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log(f"✅ ELI client created")
    log(f"   Model: {eli.model}")
    log(f"   Auth method: {eli.auth_method}")
    log(f"   API URL: {eli.ELI_API_URL}")
    log("")
    
    log("Step 3: Testing model listing...")
    try:
        models = eli.list_models()
        log(f"✅ Got {len(models)} models")
        for m in models:
            log(f"   - {m.get('id', 'unknown')}")
    except Exception as e:
        log(f"❌ Model listing failed: {e}")
        import traceback
        log(traceback.format_exc())
    log("")
    
    log("Step 4: Making API call to LLM...")
    log("   (This takes 5-15 seconds...)")
    log("")
    
    start = time.time()
    response = eli.generate_text(
        prompt="Say hello in one word",
        temperature=0.1,
        max_tokens=5
    )
    elapsed = time.time() - start
    
    log("")
    log("=" * 70)
    log("✅ SUCCESS - LLM CONNECTION WORKS!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Time: {elapsed:.2f} seconds")
    log("")
    log("✅ You can now use the LLM!")
    
except Exception as e:
    log("")
    log("=" * 70)
    log("❌ ERROR - Connection Failed")
    log("=" * 70)
    log(f"Error: {e}")
    log("")
    import traceback
    log("Full traceback:")
    log(traceback.format_exc())
    log("")
    log("Possible issues:")
    log("1. API key expired or invalid")
    log("2. Cloudflare Access credentials wrong")
    log("3. Network/proxy blocking gateway")
    log("4. Gateway temporarily unavailable")

log("")
log("Test complete. Check this file for results.")





