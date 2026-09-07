"""
Minimal API test - just get a response
"""

import sys
import time
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# Write everything to file immediately
output_file = Path("minimal_test_output.txt")
output_file.write_text("", encoding='utf-8')

def log(msg):
    print(msg)
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

log("=" * 70)
log("MINIMAL API TEST")
log("=" * 70)
log("")

try:
    log("Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log(f"✅ Config loaded: Model={eli_config.get('model')}")
    log(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    log("")
    
    log("Initializing ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log(f"✅ Client: {eli.model}, Auth={eli.auth_method}")
    log("")
    
    log("Making API call...")
    log("(Waiting for response...)")
    log("")
    
    start = time.time()
    
    response = eli.generate_text(
        prompt="Say 'API test successful' and nothing else.",
        temperature=0.1,
        max_tokens=20
    )
    
    elapsed = time.time() - start
    
    log("=" * 70)
    log("✅ SUCCESS!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Time: {elapsed:.2f}s")
    log("")
    
    # Save JSON
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model
    }
    
    json_file = Path("api_response.json")
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    log(f"✅ Saved to: {json_file}")
    
except Exception as e:
    elapsed = time.time() - start if 'start' in locals() else 0
    log("=" * 70)
    log("❌ FAILED")
    log("=" * 70)
    log(f"Error: {e}")
    log(f"Time: {elapsed:.2f}s")
    log("")
    import traceback
    log(traceback.format_exc())
    
    result = {
        "status": "failed",
        "error": str(e),
        "response_time": elapsed
    }
    json_file = Path("api_response.json")
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')

log("")
log("=" * 70)
log("DONE")
log("=" * 70)

print(f"\nCheck: {output_file} and api_response.json")




