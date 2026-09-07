"""
Test ELI with working configuration from previous tests
Based on: genai-pocs/test_eli_chat.py and ELI_INTEGRATION_SUCCESS.md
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

# Get credentials from config
API_KEY = eli_config.get("api_key")
CF_CLIENT_ID = eli_config.get("cf_access_client_id")
CF_CLIENT_SECRET = eli_config.get("cf_access_client_secret")

# Working configuration from previous tests
BASE_URL = "https://llm.example.invalid"
API_PATH = "/api/v1/llm/chat"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "CF-Access-Client-Id": CF_CLIENT_ID,
    "CF-Access-Client-Secret": CF_CLIENT_SECRET,
    "accept": "application/json",
    "Content-Type": "application/json"
}

print("=" * 70)
print("TESTING ELI API - WORKING CONFIGURATION")
print("=" * 70)
print()
print(f"Base URL: {BASE_URL}")
print(f"Endpoint: {API_PATH}")
print(f"Full URL: {BASE_URL}{API_PATH}")
print(f"API Key: {API_KEY[:30]}..." if API_KEY else "NOT SET")
print()

# Test payload
payload = {
    "model": "mistral3.2-24b",
    "messages": [
        {
            "role": "user",
            "content": "Say exactly: 'ELI API test successful'"
        }
    ],
    "temperature": 0.1,
    "max_tokens": 20
}

print("Making API call...")
print("(This takes 5-15 seconds)")
print()

url = f"{BASE_URL}{API_PATH}"

result_file = Path(__file__).parent / "eli_working_test.txt"
result_file.write_text("", encoding='utf-8')

def log(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

try:
    start = time.time()
    
    with httpx.Client(timeout=30.0, verify=False) as client:
        log(f"Request URL: {url}")
        log(f"Headers: {json.dumps({k: (v[:30] + '...' if len(str(v)) > 30 else v) for k, v in headers.items()}, indent=2)}")
        log(f"Payload: {json.dumps(payload, indent=2)}")
        log("")
        log("Sending request...")
        
        resp = client.post(url, headers=headers, json=payload)
        
        elapsed = time.time() - start
        
        log("")
        log("=" * 70)
        log(f"Response Status: {resp.status_code}")
        log("=" * 70)
        log(f"Response Headers: {json.dumps(dict(resp.headers), indent=2)}")
        log("")
        log(f"Response Body:")
        log(resp.text)
        log("")
        
        if resp.status_code == 200:
            log("=" * 70)
            log("✅ SUCCESS - API CALL WORKED!")
            log("=" * 70)
            
            try:
                result = resp.json()
                log(f"Response JSON: {json.dumps(result, indent=2)}")
                
                # Extract response text
                if "choices" in result and len(result["choices"]) > 0:
                    content = result["choices"][0].get("message", {}).get("content", "")
                    log("")
                    log(f"Extracted Response: {content}")
                elif "message" in result:
                    log("")
                    log(f"Response Message: {result['message']}")
                    
            except json.JSONDecodeError:
                log("Response is not valid JSON")
            
            log("")
            log(f"Response Time: {elapsed:.2f} seconds")
            
            # Save success
            success_file = Path(__file__).parent / "eli_success.json"
            success_file.write_text(json.dumps({
                "status": "success",
                "status_code": resp.status_code,
                "response": resp.text,
                "response_time": elapsed,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
            }, indent=2, ensure_ascii=False), encoding='utf-8')
            log(f"✅ Success saved to: {success_file}")
            
        elif resp.status_code == 403:
            log("=" * 70)
            log("❌ 403 FORBIDDEN")
            log("=" * 70)
            log("Possible issues:")
            log("  1. API key is invalid or expired")
            log("  2. Cloudflare Access credentials are wrong")
            log("  3. API key doesn't have permission for this endpoint")
            log("  4. Authentication header format is incorrect")
            
        elif resp.status_code == 404:
            log("=" * 70)
            log("❌ 404 NOT FOUND")
            log("=" * 70)
            log("Endpoint path might be incorrect!")
            log(f"Tried: {API_PATH}")
            log("Check API docs for correct endpoint")
            
        else:
            log("=" * 70)
            log(f"❌ ERROR - Status {resp.status_code}")
            log("=" * 70)
            log(f"Response: {resp.text}")
            
except httpx.TimeoutException:
    elapsed = time.time() - start if 'start' in locals() else 0
    log("")
    log("=" * 70)
    log("❌ TIMEOUT")
    log("=" * 70)
    log(f"Request timed out after {elapsed:.2f} seconds")
    log("Possible issues:")
    log("  1. Network/proxy blocking")
    log("  2. API gateway is down")
    log("  3. Endpoint is incorrect")
    
except Exception as e:
    elapsed = time.time() - start if 'start' in locals() else 0
    log("")
    log("=" * 70)
    log(f"❌ ERROR: {e}")
    log("=" * 70)
    import traceback
    log(traceback.format_exc())

log("")
log("=" * 70)
log("TEST COMPLETE")
log("=" * 70)

print(f"\n✅ Check: {result_file}")
print(f"✅ Check: eli_success.json (if successful)")




