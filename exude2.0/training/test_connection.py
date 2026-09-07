"""
Test ELI connection and timing
"""

import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TESTING ELI CONNECTION")
print("=" * 70)
print()

# Test 1: Check config
print("Step 1: Checking configuration...")
try:
    from shared.config import get_config
    config = get_config()
    eli_config = config.get("eli", {})
    print(f"✅ Config loaded")
    print(f"   Model: {eli_config.get('model', 'N/A')}")
    print(f"   API Key: {'Set' if eli_config.get('api_key') else 'Not set'}")
    print(f"   CF Access ID: {'Set' if eli_config.get('cf_access_client_id') else 'Not set'}")
except Exception as e:
    print(f"❌ Config error: {e}")
    sys.exit(1)

print()

# Test 2: Initialize ELI client
print("Step 2: Initializing ELI client...")
try:
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"✅ ELI client initialized")
    print(f"   Model: {eli.model}")
    print(f"   Auth method: {eli.auth_method}")
except Exception as e:
    print(f"❌ ELI client error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print()

# Test 3: Make a simple API call
print("Step 3: Making test API call...")
print("   (This will take a few seconds)")
print()

start_time = time.time()

try:
    response = eli.generate_text(
        prompt="Say 'Hello, this is a test' and nothing else.",
        temperature=0.1,
        max_tokens=50
    )
    
    elapsed = time.time() - start_time
    
    print(f"✅ API call successful!")
    print(f"   Response time: {elapsed:.2f} seconds")
    print(f"   Response: {response[:100]}...")
    print()
    
    # Get timing stats
    stats = eli.get_timing_stats()
    print("Timing Statistics:")
    print(f"   Total calls: {stats.get('total_calls', 0)}")
    if stats.get('total_calls', 0) > 0:
        print(f"   Avg request time: {stats.get('avg_request_time', 0):.2f}s")
        print(f"   Avg total time: {stats.get('avg_total_time', 0):.2f}s")
        print(f"   Min time: {stats.get('min_total_time', 0):.2f}s")
        print(f"   Max time: {stats.get('max_total_time', 0):.2f}s")
    
except Exception as e:
    elapsed = time.time() - start_time
    print(f"❌ API call failed after {elapsed:.2f} seconds")
    print(f"   Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print()
print("=" * 70)
print("CONNECTION TEST COMPLETE")
print("=" * 70)
print("✅ ELI connection is working!")
print("✅ API timing is working!")
print()
print("You can now run the full test suite.")




