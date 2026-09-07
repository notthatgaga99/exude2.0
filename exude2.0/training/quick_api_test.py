"""
Quick API test - writes output to file
"""

import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).parent.parent))

output_file = Path("api_test_result.txt")

with open(output_file, 'w', encoding='utf-8') as f:
    f.write("=" * 70 + "\n")
    f.write("QUICK API CONNECTION TEST\n")
    f.write("=" * 70 + "\n\n")
    
    # Test 1: Config
    f.write("Step 1: Loading config...\n")
    try:
        from shared.config import get_config
        config = get_config()
        eli_config = config.get("eli", {})
        f.write(f"✅ Config loaded\n")
        f.write(f"   Model: {eli_config.get('model', 'N/A')}\n")
        f.write(f"   API Key: {'Set' if eli_config.get('api_key') else 'Not set'}\n")
        f.write(f"   CF Access ID: {'Set' if eli_config.get('cf_access_client_id') else 'Not set'}\n\n")
    except Exception as e:
        f.write(f"❌ Config error: {e}\n")
        import traceback
        f.write(traceback.format_exc())
        sys.exit(1)
    
    # Test 2: ELI Client
    f.write("Step 2: Initializing ELI client...\n")
    try:
        from shared.llm.eli_client import get_eli_client
        eli = get_eli_client(config)
        f.write(f"✅ ELI client initialized\n")
        f.write(f"   Model: {eli.model}\n")
        f.write(f"   Auth method: {eli.auth_method}\n\n")
    except Exception as e:
        f.write(f"❌ ELI client error: {e}\n")
        import traceback
        f.write(traceback.format_exc())
        sys.exit(1)
    
    # Test 3: API Call
    f.write("Step 3: Making API call...\n")
    f.write("   (This will take a few seconds)\n\n")
    
    start_time = time.time()
    
    try:
        response = eli.generate_text(
            prompt="Say 'Hello, API test successful' and nothing else.",
            temperature=0.1,
            max_tokens=20
        )
        
        elapsed = time.time() - start_time
        
        f.write(f"✅ API CALL SUCCESSFUL!\n")
        f.write(f"   Response time: {elapsed:.2f} seconds\n")
        f.write(f"   Response: {response}\n\n")
        
        # Get timing stats
        stats = eli.get_timing_stats()
        f.write("Timing Statistics:\n")
        f.write(f"   Total calls: {stats.get('total_calls', 0)}\n")
        if stats.get('total_calls', 0) > 0:
            f.write(f"   Avg request time: {stats.get('avg_request_time', 0):.2f}s\n")
            f.write(f"   Avg total time: {stats.get('avg_total_time', 0):.2f}s\n")
            f.write(f"   Min time: {stats.get('min_total_time', 0):.2f}s\n")
            f.write(f"   Max time: {stats.get('max_total_time', 0):.2f}s\n")
        
        f.write("\n")
        f.write("=" * 70 + "\n")
        f.write("✅ API CONNECTION VERIFIED!\n")
        f.write("✅ API TIMING WORKING!\n")
        f.write("=" * 70 + "\n")
        
    except Exception as e:
        elapsed = time.time() - start_time
        f.write(f"❌ API CALL FAILED after {elapsed:.2f} seconds\n")
        f.write(f"   Error: {e}\n")
        import traceback
        f.write(traceback.format_exc())
        sys.exit(1)

print(f"✅ Test complete! Results in: {output_file}")




