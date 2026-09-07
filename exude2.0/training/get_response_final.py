"""
Final API test - writes everything to file
"""

import sys
import time
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
out_file = Path(__file__).parent / "FINAL_API_RESULT.txt"
json_file = Path(__file__).parent / "FINAL_API_RESULT.json"

out_file.write_text("Starting API test...\n", encoding='utf-8')

def write(msg):
    with open(out_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()
    print(msg)

write("=" * 70)
write("ELI API TEST - FINAL")
write("=" * 70)
write("")

try:
    write("1. Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    write(f"   ✅ Config loaded: Model={eli_config.get('model')}")
    write(f"   ✅ API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    write("")
    
    write("2. Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    write(f"   ✅ Client created: {eli.model}")
    write(f"   ✅ Auth: {eli.auth_method}")
    write(f"   ✅ URL: {eli.ELI_API_URL}")
    write("")
    
    write("3. Making API call (this takes 5-15 seconds)...")
    write("   Waiting for Mistral response...")
    write("")
    
    start = time.time()
    
    response = eli.generate_text(
        prompt="Say exactly: 'ELI API test successful'",
        temperature=0.1,
        max_tokens=15
    )
    
    elapsed = time.time() - start
    
    write("=" * 70)
    write("✅ SUCCESS - GOT LLM RESPONSE!")
    write("=" * 70)
    write(f"Response: {response}")
    write(f"Response Time: {elapsed:.2f} seconds")
    write("")
    
    stats = eli.get_timing_stats()
    write("Timing Statistics:")
    write(f"   Total calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        write(f"   Avg time: {stats.get('avg_total_time', 0):.2f}s")
        write(f"   Min time: {stats.get('min_total_time', 0):.2f}s")
        write(f"   Max time: {stats.get('max_total_time', 0):.2f}s")
    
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
    write("")
    write(f"✅ Results saved to:")
    write(f"   - {out_file}")
    write(f"   - {json_file}")
    
except Exception as e:
    elapsed = time.time() - start if 'start' in locals() else 0
    write("=" * 70)
    write("❌ ERROR")
    write("=" * 70)
    write(f"Error: {e}")
    write(f"Time: {elapsed:.2f}s")
    write("")
    import traceback
    write(traceback.format_exc())
    
    result = {
        "status": "error",
        "error": str(e),
        "traceback": traceback.format_exc(),
        "response_time": elapsed
    }
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')

write("")
write("=" * 70)
write("TEST COMPLETE")
write("=" * 70)




