"""
Test ELI API NOW - based on official docs
API Docs: https://llm.example.invalid/eli_docs#auth
"""

import sys
import time
import json
import traceback
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
output = Path(__file__).parent / "eli_api_test_result.txt"
output.write_text("", encoding='utf-8')

def log(msg):
    print(msg)
    with open(output, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

log("=" * 70)
log("ELI API TEST - Based on Official Docs")
log("Docs: https://llm.example.invalid/eli_docs#auth")
log("=" * 70)
log("")

try:
    # Step 1: Config
    log("Step 1: Loading configuration...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log(f"✅ Config loaded")
    log(f"   Model: {eli_config.get('model')}")
    log(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    log(f"   CF Access ID: {'SET' if eli_config.get('cf_access_client_id') else 'NOT SET'}")
    log("")
    
    # Step 2: ELI Client
    log("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log(f"✅ ELI client created")
    log(f"   Model: {eli.model}")
    log(f"   Auth method: {eli.auth_method}")
    log(f"   API URL: {eli.ELI_API_URL}")
    log("")
    
    # Step 3: API Call
    log("Step 3: Making API call to ELI gateway...")
    log("   Endpoint: /api/v1/llm/chat")
    log("   This will take 5-15 seconds...")
    log("")
    
    start = time.time()
    
    # Make the call
    response = eli.generate_text(
        prompt="Say exactly: 'ELI API test successful'",
        temperature=0.1,
        max_tokens=20
    )
    
    elapsed = time.time() - start
    
    log("=" * 70)
    log("✅ SUCCESS - GOT LLM RESPONSE!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Response time: {elapsed:.2f} seconds")
    log("")
    
    # Get timing stats
    stats = eli.get_timing_stats()
    log("Timing Statistics:")
    log(f"   Total API calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        log(f"   Average request time: {stats.get('avg_request_time', 0):.2f}s")
        log(f"   Average total time: {stats.get('avg_total_time', 0):.2f}s")
        log(f"   Min time: {stats.get('min_total_time', 0):.2f}s")
        log(f"   Max time: {stats.get('max_total_time', 0):.2f}s")
    
    # Save JSON result
    result = {
        "status": "success",
        "response": response,
        "response_time": elapsed,
        "model": eli.model,
        "auth_method": eli.auth_method,
        "api_url": eli.ELI_API_URL,
        "timing_stats": stats,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    
    json_file = Path(__file__).parent / "eli_api_response.json"
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    log(f"")
    log(f"✅ Result saved to: {json_file}")
    
except Exception as e:
    elapsed = time.time() - start if 'start' in locals() else 0
    log("=" * 70)
    log("❌ API CALL FAILED")
    log("=" * 70)
    log(f"Error: {e}")
    log(f"Time before failure: {elapsed:.2f}s")
    log("")
    log("Full traceback:")
    log(traceback.format_exc())
    
    # Save error
    result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc(),
        "response_time": elapsed,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    
    json_file = Path(__file__).parent / "eli_api_response.json"
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    log(f"Error saved to: {json_file}")

log("")
log("=" * 70)
log("TEST COMPLETE")
log("=" * 70)

print(f"\n✅ Check: {output}")
print(f"✅ Check: {Path(__file__).parent / 'eli_api_response.json'}")




