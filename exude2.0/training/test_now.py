"""Minimal test - prints everything immediately"""
import sys
from pathlib import Path
import time

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Force unbuffered output
sys.stdout.reconfigure(line_buffering=True)
sys.stderr.reconfigure(line_buffering=True)

print("STARTING TEST", flush=True)
print("=" * 50, flush=True)

try:
    print("Step 1: Import config...", flush=True)
    from shared.config import get_config
    config = get_config()
    print("Config loaded", flush=True)
    
    print("Step 2: Import ELI client...", flush=True)
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    print(f"Client created: {eli.model}", flush=True)
    print(f"Endpoint will be: {eli.ELI_API_URL}/api/v1/llm/generate", flush=True)
    
    print("Step 3: Test model list...", flush=True)
    models = eli.list_models()
    print(f"Got {len(models)} models - Auth works!", flush=True)
    
    print("Step 4: Making API call (wait 10-15 seconds)...", flush=True)
    start = time.time()
    response = eli.generate_text("Say hello", max_tokens=5)
    elapsed = time.time() - start
    
    print("=" * 50, flush=True)
    print("SUCCESS!", flush=True)
    print(f"Response: {response}", flush=True)
    print(f"Time: {elapsed:.2f}s", flush=True)
    
except Exception as e:
    print("=" * 50, flush=True)
    print(f"ERROR: {e}", flush=True)
    import traceback
    traceback.print_exc()
    sys.exit(1)





