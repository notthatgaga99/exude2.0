"""
Run API test - writes output immediately
"""

import sys
import time
import json
import traceback
from pathlib import Path

# Write immediately
result_file = Path(__file__).parent / "API_RESULT.txt"
json_file = Path(__file__).parent / "API_RESULT.json"

result_file.write_text("API Test Started\n", encoding='utf-8')

def log(msg):
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()
    print(msg)

log("=" * 70)
log("ELI API TEST")
log("=" * 70)
log("")

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

try:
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
    log(f"   URL: {eli.ELI_API_URL}")
    log("")
    
    log("Step 3: Making API call...")
    log("   This will take 5-15 seconds...")
    log("   Calling: " + eli.ELI_API_URL + "/api/v1/llm/chat")
    log("")
    
    start = time.time()
    
    response = eli.generate_text(
        prompt="Say exactly: 'ELI API test successful'",
        temperature=0.1,
        max_tokens=15
    )
    
    elapsed = time.time() - start
    
    log("=" * 70)
    log("✅ SUCCESS - GOT LLM RESPONSE!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Response Time: {elapsed:.2f} seconds")
    log("")
    
    stats = eli.get_timing_stats()
    log("Timing Statistics:")
    log(f"   Total calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        log(f"   Avg time: {stats.get('avg_total_time', 0):.2f}s")
        log(f"   Min time: {stats.get('min_total_time', 0):.2f}s")
        log(f"   Max time: {stats.get('max_total_time', 0):.2f}s")
    
    # Save JSON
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
    
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    log("")
    log(f"✅ Results saved to:")
    log(f"   - {result_file}")
    log(f"   - {json_file}")
    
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
    
    result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc(),
        "response_time": elapsed
    }
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    log(f"Error saved to: {json_file}")

log("")
log("=" * 70)
log("TEST COMPLETE")
log("=" * 70)

print(f"\n✅ Check: {result_file}")
print(f"✅ Check: {json_file}")




