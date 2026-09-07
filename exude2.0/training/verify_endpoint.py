"""
Verify ELI endpoint - test with actual HTTP call and show response
"""

import sys
import httpx
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

from shared.config import get_config

config = get_config()
eli_config = config.get_section("eli")

# Get credentials
api_key = eli_config.get("api_key")
cf_id = eli_config.get("cf_access_client_id")
cf_secret = eli_config.get("cf_access_client_secret")

print("=" * 70)
print("VERIFYING ELI API ENDPOINT")
print("=" * 70)
print()
print(f"Base URL: https://llm.example.invalid")
print(f"API Key: {api_key[:30]}..." if api_key else "NOT SET")
print()

# Test the actual endpoint we're using
endpoint = "/api/v1/llm/chat"
url = f"https://llm.example.invalid{endpoint}"

headers = {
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

print(f"Testing endpoint: {endpoint}")
print(f"Full URL: {url}")
print()
print("Making POST request...")
print("(This may take 10-20 seconds)")
print()

result_file = Path(__file__).parent / "endpoint_verification.txt"
result_file.write_text("", encoding='utf-8')

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

try:
    with httpx.Client(timeout=30.0, verify=False) as client:
        log(f"Request URL: {url}")
        log(f"Headers: {json.dumps({k: v[:20] + '...' if len(str(v)) > 20 else v for k, v in headers.items()}, indent=2)}")
        log(f"Payload: {json.dumps(payload, indent=2)}")
        log("")
        
        resp = client.post(url, headers=headers, json=payload)
        
        log(f"Status Code: {resp.status_code}")
        log(f"Response Headers: {dict(resp.headers)}")
        log("")
        log(f"Response Body:")
        log(resp.text)
        
        if resp.status_code == 200:
            log("")
            log("=" * 70)
            log("✅ SUCCESS - ENDPOINT WORKS!")
            log("=" * 70)
            try:
                result = resp.json()
                log(f"Response JSON: {json.dumps(result, indent=2)}")
            except:
                log("Response is not JSON")
        else:
            log("")
            log("=" * 70)
            log(f"❌ ERROR - Status {resp.status_code}")
            log("=" * 70)
            
except httpx.TimeoutException:
    log("")
    log("=" * 70)
    log("❌ TIMEOUT - Endpoint not responding")
    log("=" * 70)
    log("Possible issues:")
    log("  1. Endpoint URL is incorrect")
    log("  2. Network/proxy blocking")
    log("  3. API gateway is down")
    
except httpx.HTTPStatusError as e:
    log("")
    log("=" * 70)
    log(f"❌ HTTP ERROR - Status {e.response.status_code}")
    log("=" * 70)
    log(f"Response: {e.response.text}")
    
except Exception as e:
    log("")
    log("=" * 70)
    log(f"❌ ERROR: {e}")
    log("=" * 70)
    import traceback
    log(traceback.format_exc())

log("")
log("=" * 70)
log("VERIFICATION COMPLETE")
log("=" * 70)

print(f"\n✅ Results saved to: {result_file}")




