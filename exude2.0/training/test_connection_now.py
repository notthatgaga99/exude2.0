"""Ultra-simple LLM connection test - writes results immediately"""
import sys
import time
import json
from pathlib import Path

# Setup path
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
result_file = Path(__file__).parent / "CONNECTION_TEST_RESULT.txt"
result_json = Path(__file__).parent / "CONNECTION_TEST_RESULT.json"

def output(msg, also_print=True):
    """Write to file and optionally print"""
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()
    if also_print:
        print(msg)
        sys.stdout.flush()

# Clear and start
result_file.write_text("", encoding='utf-8')
output("=" * 70)
output("LLM CONNECTION TEST - STARTING NOW")
output("=" * 70)
output("")

result = {
    "status": "running",
    "steps": [],
    "error": None
}

try:
    # Step 1: Config
    output("Step 1: Loading configuration...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    output(f"✅ Config loaded")
    output(f"   Model: {eli_config.get('model')}")
    output(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    result["steps"].append({"step": 1, "status": "success", "message": "Config loaded"})
    output("")
    
    # Step 2: ELI Client
    output("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    output(f"✅ ELI client created")
    output(f"   Model: {eli.model}")
    output(f"   Auth: {eli.auth_method}")
    output(f"   URL: {eli.ELI_API_URL}")
    result["steps"].append({"step": 2, "status": "success", "message": "ELI client created"})
    output("")
    
    # Step 3: Quick test - list models (faster than full API call)
    output("Step 3: Testing authentication (listing models)...")
    output("   This is a quick test to verify auth works...")
    models = eli.list_models()
    output(f"✅ Authentication works! Got {len(models)} models:")
    for m in models:
        output(f"   - {m.get('id', 'unknown')}")
    result["steps"].append({"step": 3, "status": "success", "message": f"Got {len(models)} models"})
    result["models"] = [m.get('id') for m in models]
    output("")
    
    # Step 4: Full API call
    output("Step 4: Making full API call to LLM...")
    output("   (This takes 5-15 seconds, please wait...)")
    output("")
    
    start = time.time()
    response = eli.generate_text(
        prompt="Say hello in one word",
        temperature=0.1,
        max_tokens=5
    )
    elapsed = time.time() - start
    
    output("")
    output("=" * 70)
    output("✅ SUCCESS - LLM CONNECTION WORKS!")
    output("=" * 70)
    output(f"Response: {response}")
    output(f"Time: {elapsed:.2f} seconds")
    output("")
    output("✅ You can now use the LLM!")
    
    result["status"] = "success"
    result["response"] = response
    result["response_time"] = elapsed
    result["model"] = eli.model
    result["steps"].append({"step": 4, "status": "success", "message": "API call successful"})
    
except Exception as e:
    output("")
    output("=" * 70)
    output("❌ ERROR - Connection Failed")
    output("=" * 70)
    output(f"Error: {e}")
    output("")
    import traceback
    tb = traceback.format_exc()
    output("Full traceback:")
    output(tb)
    
    result["status"] = "error"
    result["error"] = str(e)
    result["traceback"] = tb
    result["steps"].append({"step": "error", "status": "failed", "message": str(e)})

# Save JSON result
result_json.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')

output("")
output("=" * 70)
output("Test complete!")
output(f"Results saved to: {result_file}")
output(f"JSON saved to: {result_json}")
output("=" * 70)





