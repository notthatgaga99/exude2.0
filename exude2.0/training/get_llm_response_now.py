"""
Get LLM response NOW - with explicit error handling
"""

import sys
import time
import json
import traceback
from pathlib import Path

# Setup
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
result_file = Path(__file__).parent / "llm_response_result.txt"
result_file.write_text("Starting test...\n", encoding='utf-8')

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

try:
    log("=" * 70)
    log("GETTING LLM RESPONSE")
    log("=" * 70)
    log("")
    
    log("Step 1: Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log(f"✅ Config loaded")
    log(f"   Model: {eli_config.get('model')}")
    log(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    log("")
    
    log("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log(f"✅ ELI client created")
    log(f"   Model: {eli.model}")
    log(f"   Auth: {eli.auth_method}")
    log("")
    
    log("Step 3: Making API call...")
    log("   This will take 5-15 seconds...")
    log("")
    
    start = time.time()
    
    response = eli.generate_text(
        prompt="Say exactly: 'Hello, API test successful'",
        temperature=0.1,
        max_tokens=15
    )
    
    elapsed = time.time() - start
    
    log("=" * 70)
    log("✅ SUCCESS - GOT LLM RESPONSE!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Time: {elapsed:.2f} seconds")
    log("")
    
    # Save JSON
    json_result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    
    json_file = Path(__file__).parent / "llm_response.json"
    json_file.write_text(json.dumps(json_result, indent=2, ensure_ascii=False), encoding='utf-8')
    log(f"✅ Saved to: {json_file}")
    
except Exception as e:
    elapsed = time.time() - start if 'start' in locals() else 0
    log("=" * 70)
    log("❌ ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    log(f"Time: {elapsed:.2f}s")
    log("")
    log("Traceback:")
    log(traceback.format_exc())
    
    json_result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc(),
        "response_time": elapsed
    }
    
    json_file = Path(__file__).parent / "llm_response.json"
    json_file.write_text(json.dumps(json_result, indent=2, ensure_ascii=False), encoding='utf-8')

log("")
log("=" * 70)
log("DONE")
log("=" * 70)

print(f"\n✅ Check: {result_file}")
print(f"✅ Check: {Path(__file__).parent / 'llm_response.json'}")




