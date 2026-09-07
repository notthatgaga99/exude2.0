"""
Test ELI endpoint directly - check what's actually available
"""

import sys
import httpx
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

print("=" * 70)
print("TESTING ELI ENDPOINT DIRECTLY")
print("=" * 70)
print()

# Load config
from shared.config import get_config
config = get_config()
eli_config = config.get_section("eli")

api_key = eli_config.get("api_key")
cf_id = eli_config.get("cf_access_client_id")
cf_secret = eli_config.get("cf_access_client_secret")

print("Config loaded:")
print(f"  API Key: {api_key[:20]}..." if api_key else "  API Key: NOT SET")
print(f"  CF ID: {'SET' if cf_id else 'NOT SET'}")
print(f"  CF Secret: {'SET' if cf_secret else 'NOT SET'}")
print()

# Test endpoints
base_url = "https://llm.example.invalid"
endpoints_to_test = [
    "/api/v1/llm/chat",
    "/api/v1/chat",
    "/api/llm/chat",
    "/api/chat",
    "/v1/llm/chat",
    "/llm/chat",
    "/chat",
    "/api/v1/models",
    "/api/models",
    "/models"
]

headers = {
    "Authorization": f"Bearer {api_key}",
    "CF-Access-Client-Id": cf_id,
    "CF-Access-Client-Secret": cf_secret,
    "Content-Type": "application/json",
    "accept": "application/json"
}

print("Testing endpoints...")
print("-" * 70)

results = []

for endpoint in endpoints_to_test:
    url = f"{base_url}{endpoint}"
    print(f"\nTesting: {endpoint}")
    
    try:
        # Try GET first (for list endpoints)
        with httpx.Client(timeout=10.0, verify=False) as client:
            resp = client.get(url, headers=headers)
            print(f"  GET Status: {resp.status_code}")
            if resp.status_code == 200:
                print(f"  ✅ SUCCESS! Response: {resp.text[:100]}")
                results.append({"endpoint": endpoint, "method": "GET", "status": resp.status_code, "success": True})
            elif resp.status_code == 404:
                print(f"  ❌ Not found")
            elif resp.status_code == 405:
                print(f"  ⚠️  Method not allowed (try POST)")
                # Try POST
                payload = {
                    "model": "mistral3.2-24b",
                    "messages": [{"role": "user", "content": "Say hello"}],
                    "temperature": 0.1,
                    "max_tokens": 10
                }
                resp_post = client.post(url, headers=headers, json=payload)
                print(f"  POST Status: {resp_post.status_code}")
                if resp_post.status_code == 200:
                    print(f"  ✅ POST SUCCESS! Response: {resp_post.text[:200]}")
                    results.append({"endpoint": endpoint, "method": "POST", "status": resp_post.status_code, "success": True, "response": resp_post.text[:200]})
                else:
                    print(f"  POST Error: {resp_post.text[:200]}")
            else:
                print(f"  Status {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        print(f"  ❌ Error: {e}")

print("\n" + "=" * 70)
print("SUMMARY")
print("=" * 70)

if results:
    print("\n✅ Working endpoints:")
    for r in results:
        print(f"  {r['endpoint']} ({r['method']}) - Status: {r['status']}")
else:
    print("\n❌ No working endpoints found")
    print("\nPossible issues:")
    print("  1. Endpoint path is incorrect")
    print("  2. Authentication headers are wrong")
    print("  3. API gateway is not accessible")
    print("  4. Network/proxy issues")

# Save results
result_file = Path(__file__).parent / "endpoint_test_results.json"
result_file.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding='utf-8')
print(f"\nResults saved to: {result_file}")




