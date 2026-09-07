"""
Check gateway status - write results with absolute path
"""

import sys
import httpx
import time
import os
from pathlib import Path

# Get absolute path
script_dir = Path(__file__).parent.absolute()
result_file = script_dir / "GATEWAY_RESULT.txt"

# Write immediately
result_file.write_text("Gateway Check Started\n", encoding='utf-8')

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

log("=" * 70)
log("ELI GATEWAY STATUS CHECK")
log("=" * 70)
log("")

base_url = "https://llm.example.invalid"

# Test 1: Connectivity
log("Test 1: Basic Connectivity")
log("-" * 70)

try:
    start = time.time()
    with httpx.Client(timeout=10.0, verify=False) as client:
        resp = client.get(base_url, follow_redirects=True)
        elapsed = time.time() - start
        log(f"✅ Gateway is REACHABLE")
        log(f"   Status: {resp.status_code}")
        log(f"   Time: {elapsed:.2f}s")
        gateway_up = True
except Exception as e:
    log(f"❌ Gateway NOT REACHABLE: {e}")
    gateway_up = False

log("")

# Test 2: List models
if gateway_up:
    log("Test 2: List Models Endpoint")
    log("-" * 70)
    
    base = Path(__file__).parent.parent
    sys.path.insert(0, str(base))
    
    try:
        from shared.config import get_config
        from shared.llm.eli_client import get_eli_client
        
        config = get_config()
        eli = get_eli_client(config)
        
        start = time.time()
        models = eli.list_models()
        elapsed = time.time() - start
        
        log(f"✅ List Models: SUCCESS")
        log(f"   Time: {elapsed:.2f}s")
        log(f"   Models: {len(models)}")
        if models:
            log(f"   IDs: {[m.get('id') for m in models[:3]]}")
    except Exception as e:
        log(f"❌ List Models Failed: {e}")
        import traceback
        log(traceback.format_exc())

log("")
log("=" * 70)
log(f"Results saved to: {result_file}")
log("=" * 70)

print(f"\n✅ Check: {result_file}")




