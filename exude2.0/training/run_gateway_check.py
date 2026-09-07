"""
Run gateway check and print results immediately
"""

import sys
import httpx
import json
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("=" * 70)
print("ELI GATEWAY STATUS CHECK")
print("=" * 70)
print()

# Test 1: Basic connectivity
print("Test 1: Basic Gateway Connectivity")
print("-" * 70)
base_url = "https://llm.example.invalid"

try:
    start = time.time()
    with httpx.Client(timeout=10.0, verify=False) as client:
        resp = client.get(base_url, follow_redirects=True)
        elapsed = time.time() - start
        print(f"✅ Gateway is REACHABLE")
        print(f"   Status Code: {resp.status_code}")
        print(f"   Response Time: {elapsed:.2f}s")
        gateway_up = True
except httpx.TimeoutException:
    print("❌ TIMEOUT - Gateway not responding")
    print("   Gateway might be DOWN")
    gateway_up = False
except httpx.ConnectError as e:
    print(f"❌ CONNECTION ERROR")
    print(f"   Cannot reach gateway: {e}")
    print("   Gateway might be DOWN or network blocking")
    gateway_up = False
except Exception as e:
    print(f"❌ ERROR: {e}")
    gateway_up = False

print()

# Test 2: List models (if gateway is up)
if gateway_up:
    print("Test 2: List Models Endpoint")
    print("-" * 70)
    
    try:
        from shared.config import get_config
        from shared.llm.eli_client import get_eli_client
        
        config = get_config()
        eli = get_eli_client(config)
        
        start = time.time()
        models = eli.list_models()
        elapsed = time.time() - start
        
        print(f"✅ List Models Endpoint WORKS")
        print(f"   Response Time: {elapsed:.2f}s")
        print(f"   Models Found: {len(models)}")
        if models:
            print(f"   Model IDs: {[m.get('id', 'unknown') for m in models[:5]]}")
        list_works = True
    except Exception as e:
        print(f"❌ List Models Failed: {e}")
        list_works = False
    
    print()
    
    # Test 3: Chat endpoint
    print("Test 3: Chat Endpoint")
    print("-" * 70)
    
    eli_config = config.get_section("eli")
    headers = {
        "Authorization": f"Bearer {eli_config.get('api_key')}",
        "CF-Access-Client-Id": eli_config.get("cf_access_client_id"),
        "CF-Access-Client-Secret": eli_config.get("cf_access_client_secret"),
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
            resp = client.post(url, headers=headers, json=payload)
            elapsed = time.time() - start
            
            print(f"Status Code: {resp.status_code}")
            print(f"Response Time: {elapsed:.2f}s")
            
            if resp.status_code == 200:
                print("✅ CHAT ENDPOINT WORKS!")
                try:
                    result = resp.json()
                    if "choices" in result:
                        content = result["choices"][0].get("message", {}).get("content", "")
                        print(f"   Response: {content}")
                    else:
                        print(f"   Response: {resp.text[:200]}")
                except:
                    print(f"   Response: {resp.text[:200]}")
            elif resp.status_code == 403:
                print("❌ 403 FORBIDDEN - Authentication issue")
                print("   Gateway is UP but API key/credentials are wrong")
            elif resp.status_code == 404:
                print("❌ 404 NOT FOUND - Endpoint path is wrong")
            elif resp.status_code == 503:
                print("❌ 503 SERVICE UNAVAILABLE")
                print("   Gateway is UP but chat service is DOWN")
            else:
                print(f"⚠️  Status {resp.status_code}: {resp.text[:200]}")
    except httpx.TimeoutException:
        print("❌ TIMEOUT - Chat endpoint not responding")
    except Exception as e:
        print(f"❌ ERROR: {e}")

print()
print("=" * 70)
print("STATUS SUMMARY")
print("=" * 70)
if gateway_up:
    print("✅ Gateway: UP and ACCESSIBLE")
else:
    print("❌ Gateway: DOWN or NOT ACCESSIBLE")
print("=" * 70)




