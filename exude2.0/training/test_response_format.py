"""Test to see actual API response format"""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TESTING API RESPONSE FORMAT")
print("=" * 70)
print()

try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    
    print("Making test API call...")
    print()
    
    # Make a simple call
    response = eli.generate_text("Say hello", max_tokens=10)
    
    print("Response received:")
    print(f"Type: {type(response)}")
    print(f"Length: {len(response)}")
    print(f"Content: {response}")
    print()
    
    # Also check the raw response by modifying the client temporarily
    print("Checking raw API response...")
    import httpx
    headers = eli._get_headers()
    payload = {
        "model": eli.model,
        "prompt": "Say hello",
        "temperature": 0.1,
        "max_tokens": 10,
        "stream": False
    }
    
    with httpx.Client(timeout=30, verify=False) as client:
        resp = client.post(
            f"{eli.ELI_API_URL}/api/v1/llm/generate",
            headers=headers,
            json=payload
        )
        resp.raise_for_status()
        raw_result = resp.json()
        
        print("Raw API response structure:")
        print(json.dumps(raw_result, indent=2))
        print()
        
        # Check what fields exist
        print("Response fields:")
        for key in raw_result.keys():
            print(f"  - {key}: {type(raw_result[key])}")
            if isinstance(raw_result[key], (list, dict)):
                if isinstance(raw_result[key], list) and len(raw_result[key]) > 0:
                    print(f"    First item type: {type(raw_result[key][0])}")
                    if isinstance(raw_result[key][0], dict):
                        print(f"    First item keys: {list(raw_result[key][0].keys())}")
        
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()




