"""
Check if ELI gateway is up and accessible
"""

import sys
import httpx
import json
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

from shared.config import get_config

config = get_config()
eli_config = config.get_section("eli")

api_key = eli_config.get("api_key")
cf_id = eli_config.get("cf_access_client_id")
cf_secret = eli_config.get("cf_access_client_secret")

base_url = "https://llm.example.invalid"

print("=" * 70)
print("CHECKING ELI GATEWAY STATUS")
print("=" * 70)
print()
print(f"Gateway URL: {base_url}")
print()

result_file = Path(__file__).parent / "gateway_status.txt"
result_file.write_text("", encoding='utf-8')

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

# Test 1: Basic connectivity
log("Test 1: Basic connectivity check...")
log("-" * 70)
try:
    start = time.time()
    with httpx.Client(timeout=10.0, verify=False) as client:
        # Try to reach the base URL
        resp = client.get(base_url, follow_redirects=True)
        elapsed = time.time() - start
        log(f"✅ Gateway is reachable!")
        log(f"   Status: {resp.status_code}")
        log(f"   Response time: {elapsed:.2f}s")
        log(f"   Response length: {len(resp.text)} bytes")
        if resp.status_code in [200, 301, 302, 403, 404]:
            log("   ✅ Gateway is UP (any response means it's accessible)")
        else:
            log(f"   ⚠️  Unexpected status: {resp.status_code}")
except httpx.TimeoutException:
    log("❌ TIMEOUT - Gateway not responding")
    log("   Gateway might be DOWN or network is blocking")
except httpx.ConnectError as e:
    log(f"❌ CONNECTION ERROR - Cannot reach gateway")
    log(f"   Error: {e}")
    log("   Possible issues:")
    log("     - Gateway is DOWN")
    log("     - Network/proxy blocking")
    log("     - DNS resolution failed")
except Exception as e:
    log(f"❌ ERROR: {e}")

log("")

# Test 2: List models endpoint (simpler, might work)
log("Test 2: Testing /api/v1/llm/list endpoint...")
log("-" * 70)

headers = {
    "Authorization": f"Bearer {api_key}",
    "CF-Access-Client-Id": cf_id,
    "CF-Access-Client-Secret": cf_secret,
    "accept": "application/json"
}

try:
    start = time.time()
    with httpx.Client(timeout=15.0, verify=False) as client:
        url = f"{base_url}/api/v1/llm/list"
        log(f"URL: {url}")
        resp = client.get(url, headers=headers)
        elapsed = time.time() - start
        
        log(f"Status: {resp.status_code}")
        log(f"Response time: {elapsed:.2f}s")
        log("")
        
        if resp.status_code == 200:
            log("✅ LIST MODELS ENDPOINT WORKS!")
            try:
                result = resp.json()
                log(f"Response: {json.dumps(result, indent=2)}")
                if "models" in result:
                    log(f"   Available models: {result['models']}")
            except:
                log(f"Response text: {resp.text[:500]}")
        elif resp.status_code == 403:
            log("❌ 403 FORBIDDEN - Authentication issue")
            log("   Gateway is UP but credentials are wrong")
        elif resp.status_code == 404:
            log("❌ 404 NOT FOUND - Endpoint path might be wrong")
        else:
            log(f"⚠️  Status {resp.status_code}: {resp.text[:200]}")
            
except httpx.TimeoutException:
    log("❌ TIMEOUT - Endpoint not responding")
except Exception as e:
    log(f"❌ ERROR: {e}")
    import traceback
    log(traceback.format_exc())

log("")

# Test 3: Chat endpoint
log("Test 3: Testing /api/v1/llm/chat endpoint...")
log("-" * 70)

headers_post = {
    "Authorization": f"Bearer {api_key}",
    "CF-Access-Client-Id": cf_id,
    "CF-Access-Client-Secret": cf_secret,
    "Content-Type": "application/json",
    "accept": "application/json"
}

payload = {
    "model": "mistral3.2-24b",
    "messages": [{"role": "user", "content": "Say hello"}],
    "temperature": 0.1,
    "max_tokens": 10
}

try:
    start = time.time()
    with httpx.Client(timeout=20.0, verify=False) as client:
        url = f"{base_url}/api/v1/llm/chat"
        log(f"URL: {url}")
        log("Making POST request...")
        resp = client.post(url, headers=headers_post, json=payload)
        elapsed = time.time() - start
        
        log(f"Status: {resp.status_code}")
        log(f"Response time: {elapsed:.2f}s")
        log("")
        
        if resp.status_code == 200:
            log("✅ CHAT ENDPOINT WORKS!")
            try:
                result = resp.json()
                if "choices" in result:
                    content = result["choices"][0].get("message", {}).get("content", "")
                    log(f"Response: {content}")
                else:
                    log(f"Response: {json.dumps(result, indent=2)[:500]}")
            except:
                log(f"Response text: {resp.text[:500]}")
        elif resp.status_code == 403:
            log("❌ 403 FORBIDDEN - Authentication issue")
            log("   Gateway is UP but API key/credentials are wrong")
        elif resp.status_code == 404:
            log("❌ 404 NOT FOUND - Endpoint path is wrong")
        elif resp.status_code == 503:
            log("❌ 503 SERVICE UNAVAILABLE - Gateway is UP but service is down")
        else:
            log(f"Status {resp.status_code}: {resp.text[:200]}")
            
except httpx.TimeoutException:
    log("❌ TIMEOUT - Chat endpoint not responding")
    log("   Gateway might be slow or endpoint is down")
except Exception as e:
    log(f"❌ ERROR: {e}")
    import traceback
    log(traceback.format_exc())

log("")
log("=" * 70)
log("GATEWAY STATUS SUMMARY")
log("=" * 70)

# Read back the results to create summary
with open(result_file, 'r', encoding='utf-8') as f:
    content = f.read()
    
    if "Gateway is UP" in content or "reachable" in content:
        log("✅ Gateway is ACCESSIBLE")
    else:
        log("❌ Gateway is NOT ACCESSIBLE")
    
    if "LIST MODELS ENDPOINT WORKS" in content:
        log("✅ List models endpoint: WORKING")
    elif "403" in content and "list" in content.lower():
        log("⚠️  List models endpoint: AUTHENTICATION ISSUE")
    else:
        log("❌ List models endpoint: NOT WORKING")
    
    if "CHAT ENDPOINT WORKS" in content:
        log("✅ Chat endpoint: WORKING")
    elif "403" in content and "chat" in content.lower():
        log("⚠️  Chat endpoint: AUTHENTICATION ISSUE")
    elif "503" in content:
        log("❌ Chat endpoint: SERVICE UNAVAILABLE (gateway up, service down)")
    else:
        log("❌ Chat endpoint: NOT WORKING")

log("")
log("=" * 70)
log("Check full details in: " + str(result_file))
log("=" * 70)

print(f"\n✅ Results saved to: {result_file}")




