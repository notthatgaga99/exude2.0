"""Verify the payload fix is working"""
import sys
import json
import logging
from pathlib import Path

# Enable debug logging
logging.basicConfig(level=logging.DEBUG)

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("VERIFYING API PAYLOAD FIX")
print("=" * 70)
print()

try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    
    print("✅ ELI client created")
    print(f"   Model: {eli.model}")
    print(f"   Endpoint: {eli.ELI_API_URL}/api/v1/llm/generate")
    print()
    
    print("Making test API call...")
    print("(Check the payload structure in the request)")
    print()
    
    # Make a simple test call
    response = eli.generate_text(
        prompt="Say hello in one word",
        system_prompt="You are a helpful assistant",
        temperature=0.1,
        max_tokens=5
    )
    
    print()
    print("=" * 70)
    print("✅ SUCCESS!")
    print("=" * 70)
    print(f"Response: {response}")
    print()
    print("✅ Payload fix is working correctly!")
    print("   The API accepted the request with 'prompt' field")
    
except Exception as e:
    print()
    print("=" * 70)
    print("❌ ERROR")
    print("=" * 70)
    print(f"Error: {e}")
    print()
    
    # Check if it's the same payload error
    if "prompt" in str(e).lower() or "Field required" in str(e):
        print("⚠️  Still getting payload error - checking payload structure...")
        print("   This might be a caching issue - try restarting Python")
    
    import traceback
    traceback.print_exc()




