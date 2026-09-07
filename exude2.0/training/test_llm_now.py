"""Quick LLM test - writes to stdout and file immediately"""
import sys
import time
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Write to both file and print
result_file = Path(__file__).parent / "llm_test_now.txt"

def output(msg):
    print(msg)
    with open(result_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

result_file.write_text("", encoding='utf-8')

output("=" * 70)
output("LLM CONNECTION TEST - RUNNING NOW")
output("=" * 70)
output("")

try:
    output("Loading config...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    output(f"Config loaded. Model: {eli_config.get('model')}")
    output(f"API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    output("")
    
    output("Creating ELI client...")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    output(f"ELI client created. Model: {eli.model}, Auth: {eli.auth_method}")
    output(f"API URL: {eli.ELI_API_URL}")
    output("")
    
    output("Making API call (takes 5-15 seconds)...")
    output("Prompt: 'Say hello'")
    output("")
    
    start = time.time()
    response = eli.generate_text("Say hello", max_tokens=5)
    elapsed = time.time() - start
    
    output("=" * 70)
    output("✅ SUCCESS - LLM IS CONNECTED!")
    output("=" * 70)
    output(f"Response: {response}")
    output(f"Time: {elapsed:.2f}s")
    output("")
    output("✅ The LLM is successfully connected to our app!")
    
except Exception as e:
    output("")
    output("=" * 70)
    output("❌ ERROR")
    output("=" * 70)
    output(f"Error: {e}")
    import traceback
    output(traceback.format_exc())

output("")
output(f"Results saved to: {result_file}")

