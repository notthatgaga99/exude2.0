"""Test the fixed response parsing"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TESTING FIXED RESPONSE PARSING")
print("=" * 70)
print()

try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    
    print("Making test API call...")
    print()
    
    response = eli.generate_text("Say hello in one word", max_tokens=5)
    
    print("=" * 70)
    print("RESPONSE RECEIVED")
    print("=" * 70)
    print(f"Response: {response}")
    print(f"Length: {len(response)} chars")
    print()
    
    if response and len(response) > 50 and "completions" not in response.lower():
        print("✅ SUCCESS - Got actual LLM response!")
        print("✅ Response parsing is working correctly!")
    else:
        print("⚠️  Response still looks wrong")
        print(f"   Content: {response}")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()




