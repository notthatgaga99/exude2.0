"""
Quick check - verify everything works
"""

import sys
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

result_file = Path(__file__).parent / "quick_check_result.txt"

with open(result_file, 'w', encoding='utf-8') as f:
    f.write("Quick Check Results\n")
    f.write("=" * 70 + "\n\n")
    
    # Test 1: Config
    try:
        from shared.config import get_config
        config = get_config()
        eli_config = config.get_section("eli")
        f.write("✅ Config loaded\n")
        f.write(f"   Model: {eli_config.get('model')}\n")
        f.write(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}\n")
        f.write(f"   CF ID: {'SET' if eli_config.get('cf_access_client_id') else 'NOT SET'}\n\n")
    except Exception as e:
        f.write(f"❌ Config error: {e}\n\n")
        import traceback
        f.write(traceback.format_exc())
    
    # Test 2: ELI Client
    try:
        from shared.llm.eli_client import get_eli_client
        eli = get_eli_client(config)
        f.write("✅ ELI client created\n")
        f.write(f"   Model: {eli.model}\n")
        f.write(f"   Auth: {eli.auth_method}\n")
        f.write(f"   URL: {eli.ELI_API_URL}\n\n")
    except Exception as e:
        f.write(f"❌ ELI client error: {e}\n\n")
        import traceback
        f.write(traceback.format_exc())
    
    # Test 3: API Call
    try:
        import time
        f.write("Making API call...\n")
        f.write("(This takes 5-15 seconds)\n\n")
        f.flush()
        
        start = time.time()
        response = eli.generate_text(
            prompt="Say 'test'",
            max_tokens=5
        )
        elapsed = time.time() - start
        
        f.write("=" * 70 + "\n")
        f.write("✅ API CALL SUCCESSFUL!\n")
        f.write("=" * 70 + "\n")
        f.write(f"Response: {response}\n")
        f.write(f"Time: {elapsed:.2f}s\n")
    except Exception as e:
        elapsed = time.time() - start if 'start' in locals() else 0
        f.write("=" * 70 + "\n")
        f.write("❌ API CALL FAILED\n")
        f.write("=" * 70 + "\n")
        f.write(f"Error: {e}\n")
        f.write(f"Time: {elapsed:.2f}s\n\n")
        import traceback
        f.write(traceback.format_exc())

print(f"✅ Check result: {result_file}")




