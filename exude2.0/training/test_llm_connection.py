"""Direct LLM connection test - minimal and simple"""
import sys
import time
from pathlib import Path

# Setup
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file in current directory
output = Path(__file__).parent / "llm_connection_test.txt"

def log(msg):
    print(msg)
    with open(output, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

# Clear file
output.write_text("", encoding='utf-8')

log("=" * 70)
log("LLM CONNECTION TEST")
log("=" * 70)
log("")

try:
    # Step 1: Load config
    log("Step 1: Loading configuration...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log(f"✅ Config loaded")
    log(f"   Model: {eli_config.get('model', 'NOT SET')}")
    log(f"   API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    log(f"   CF Client ID: {'SET' if eli_config.get('cf_access_client_id') else 'NOT SET'}")
    log("")
    
    # Step 2: Create ELI client
    log("Step 2: Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log(f"✅ ELI client created")
    log(f"   Model: {eli.model}")
    log(f"   Auth method: {eli.auth_method}")
    log(f"   API URL: {eli.ELI_API_URL}")
    log("")
    
    # Step 3: Make API call
    log("Step 3: Making API call to LLM...")
    log("   This will take 5-15 seconds...")
    log("   Prompt: 'Say hello'")
    log("")
    
    start_time = time.time()
    
    response = eli.generate_text(
        prompt="Say hello",
        temperature=0.1,
        max_tokens=10
    )
    
    elapsed = time.time() - start_time
    
    log("=" * 70)
    log("✅ SUCCESS - LLM RESPONDED!")
    log("=" * 70)
    log(f"Response: {response}")
    log(f"Response time: {elapsed:.2f} seconds")
    log("")
    log("✅ We can successfully hit the LLM API!")
    
except ImportError as e:
    log("")
    log("=" * 70)
    log("❌ IMPORT ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    log("This means a required module is missing.")
    import traceback
    log(traceback.format_exc())
    
except Exception as e:
    log("")
    log("=" * 70)
    log("❌ ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    log("")
    import traceback
    log("Full traceback:")
    log(traceback.format_exc())

log("")
log("=" * 70)
log("TEST COMPLETE")
log("=" * 70)
log(f"Output file: {output}")
log(f"Full path: {output.absolute()}")

print(f"\n✅ Test complete! Check: {output}")


