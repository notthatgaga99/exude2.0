"""Verify LLM Connection - Comprehensive Diagnostic"""
import sys
import time
import json
from pathlib import Path
from datetime import datetime

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Output file
output_file = Path(__file__).parent / "llm_connection_status.txt"
json_file = Path(__file__).parent / "llm_connection_status.json"

result = {
    "timestamp": datetime.now().isoformat(),
    "status": "unknown",
    "steps": [],
    "connection_test": None,
    "error": None
}

def log(msg, step_status="info"):
    print(msg)
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(f"{msg}\n")
        f.flush()
    result["steps"].append({"message": msg, "status": step_status, "time": datetime.now().isoformat()})

# Clear and start
output_file.write_text("", encoding='utf-8')

log("=" * 70)
log("LLM CONNECTION DIAGNOSTIC TEST")
log("=" * 70)
log("")

try:
    # Step 1: Check config file exists
    log("Step 1: Checking configuration file...")
    config_path = base / "shared" / "config" / "config.yaml"
    if config_path.exists():
        log(f"  ✅ Config file exists: {config_path}")
    else:
        log(f"  ❌ Config file NOT found: {config_path}", "error")
        raise FileNotFoundError(f"Config file not found: {config_path}")
    
    # Step 2: Load config
    log("Step 2: Loading configuration...")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    
    log(f"  ✅ Config loaded successfully")
    log(f"  Model: {eli_config.get('model', 'NOT SET')}")
    log(f"  API Key: {'SET' if eli_config.get('api_key') else '❌ NOT SET'}")
    log(f"  CF Client ID: {'SET' if eli_config.get('cf_access_client_id') else '❌ NOT SET'}")
    log(f"  CF Client Secret: {'SET' if eli_config.get('cf_access_client_secret') else '❌ NOT SET'}")
    
    if not eli_config.get('api_key'):
        raise ValueError("API key not configured!")
    if not eli_config.get('cf_access_client_id'):
        raise ValueError("CF Access Client ID not configured!")
    
    # Step 3: Import ELI client
    log("Step 3: Importing ELI client...")
    from shared.llm.eli_client import get_eli_client
    log("  ✅ ELI client module imported")
    
    # Step 4: Create ELI client
    log("Step 4: Creating ELI client instance...")
    eli = get_eli_client(config)
    log(f"  ✅ ELI client created")
    log(f"  Model: {eli.model}")
    log(f"  Auth method: {eli.auth_method}")
    log(f"  API URL: {eli.ELI_API_URL}")
    
    # Step 5: Test API connection
    log("Step 5: Testing API connection...")
    log("  Making test API call (this takes 5-15 seconds)...")
    log("  Prompt: 'Say hello'")
    log("")
    
    start_time = time.time()
    try:
        response = eli.generate_text(
            prompt="Say hello",
            temperature=0.1,
            max_tokens=10
        )
        elapsed = time.time() - start_time
        
        result["status"] = "success"
        result["connection_test"] = {
            "success": True,
            "response": response,
            "response_time": elapsed,
            "model": eli.model
        }
        
        log("=" * 70)
        log("✅ SUCCESS - LLM IS CONNECTED!")
        log("=" * 70)
        log(f"Response: {response}")
        log(f"Response time: {elapsed:.2f} seconds")
        log(f"Model: {eli.model}")
        log("")
        log("✅ The LLM is successfully connected to our app!")
        log("✅ We can make API calls and get responses!")
        
    except Exception as api_error:
        elapsed = time.time() - start_time
        result["status"] = "api_error"
        result["connection_test"] = {
            "success": False,
            "error": str(api_error),
            "response_time": elapsed
        }
        log("=" * 70)
        log("❌ API CALL FAILED")
        log("=" * 70)
        log(f"Error: {api_error}")
        log(f"Time before failure: {elapsed:.2f}s")
        log("")
        log("Possible issues:")
        log("  - Network connectivity to ELI gateway")
        log("  - Invalid API credentials")
        log("  - Cloudflare Access authentication failed")
        log("  - API endpoint not reachable")
        raise
    
except ImportError as e:
    result["status"] = "import_error"
    result["error"] = str(e)
    log("")
    log("=" * 70)
    log("❌ IMPORT ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    log("This means a required Python module is missing.")
    import traceback
    log(traceback.format_exc())
    
except Exception as e:
    result["status"] = "error"
    result["error"] = str(e)
    log("")
    log("=" * 70)
    log("❌ ERROR")
    log("=" * 70)
    log(f"Error: {e}")
    import traceback
    log("Full traceback:")
    log(traceback.format_exc())

# Save JSON result
with open(json_file, 'w', encoding='utf-8') as f:
    json.dump(result, f, indent=2, ensure_ascii=False, default=str)

log("")
log("=" * 70)
log("DIAGNOSTIC COMPLETE")
log("=" * 70)
log(f"Text output: {output_file}")
log(f"JSON output: {json_file}")

print(f"\n✅ Diagnostic complete! Check: {output_file}")


