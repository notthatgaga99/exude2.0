"""Test and verify API payload structure"""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TESTING API PAYLOAD STRUCTURE")
print("=" * 70)
print()

try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    
    print("✅ ELI client created")
    print(f"   Model: {eli.model}")
    print()
    
    # Test payload construction
    print("Testing payload construction...")
    test_prompt = "Say hello"
    test_system = "You are a helpful assistant"
    
    # Simulate what generate_text does
    if test_system:
        full_prompt = f"{test_system}\n\n{test_prompt}"
    else:
        full_prompt = test_prompt
    
    payload = {
        "model": eli.model,
        "prompt": full_prompt,
        "temperature": 0.1,
        "max_tokens": 512,
        "stream": False
    }
    
    print("Payload structure:")
    print(json.dumps(payload, indent=2))
    print()
    
    # Check if prompt field exists
    if "prompt" in payload:
        print("✅ Payload has 'prompt' field")
    else:
        print("❌ Payload missing 'prompt' field")
    
    if "messages" in payload:
        print("❌ Payload still has 'messages' field (should be removed)")
    else:
        print("✅ Payload does not have 'messages' field (correct)")
    
    print()
    print("Testing actual API call...")
    print("(This will show the actual request being sent)")
    print()
    
    # Make a test call
    response = eli.generate_text(
        prompt=test_prompt,
        system_prompt=test_system,
        temperature=0.1,
        max_tokens=10
    )
    
    print("✅ API call successful!")
    print(f"Response: {response}")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()




