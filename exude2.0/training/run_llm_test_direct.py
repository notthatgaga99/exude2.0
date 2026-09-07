"""Direct LLM test that ensures output is written"""
import sys
import time
import json
from pathlib import Path

base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

# Use absolute path to ensure file is created
output_file = Path(__file__).parent.absolute() / "llm_test_result.txt"
json_file = Path(__file__).parent.absolute() / "llm_test_result.json"

result = {
    "status": "running",
    "steps": [],
    "response": None,
    "error": None
}

def log_step(step, status, details=""):
    result["steps"].append({"step": step, "status": status, "details": details})
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

try:
    # Step 1: Config
    log_step("1", "loading", "Loading configuration")
    from shared.config import get_config
    config = get_config()
    eli_config = config.get_section("eli")
    log_step("1", "success", f"Config loaded. Model: {eli_config.get('model')}, API Key: {'SET' if eli_config.get('api_key') else 'NOT SET'}")
    
    # Step 2: ELI Client
    log_step("2", "loading", "Creating ELI client")
    from shared.llm.eli_client import get_eli_client
    eli = get_eli_client(config)
    log_step("2", "success", f"ELI client created. Model: {eli.model}, Auth: {eli.auth_method}")
    
    # Step 3: API Call
    log_step("3", "loading", "Making API call to LLM (takes 5-15 seconds)")
    start_time = time.time()
    response = eli.generate_text(
        prompt="Say hello",
        temperature=0.1,
        max_tokens=10
    )
    elapsed = time.time() - start_time
    
    result["status"] = "success"
    result["response"] = response
    result["response_time"] = elapsed
    log_step("3", "success", f"Got response: {response} (Time: {elapsed:.2f}s)")
    
    # Write text output
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("LLM CONNECTION TEST - SUCCESS\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"✅ We can successfully hit the LLM API!\n\n")
        f.write(f"Model: {eli.model}\n")
        f.write(f"Response: {response}\n")
        f.write(f"Response Time: {elapsed:.2f} seconds\n")
        f.write("\n")
        f.write("All steps completed successfully:\n")
        for step in result["steps"]:
            f.write(f"  Step {step['step']}: {step['status']} - {step['details']}\n")
    
except Exception as e:
    result["status"] = "error"
    result["error"] = str(e)
    import traceback
    result["traceback"] = traceback.format_exc()
    log_step("error", "failed", str(e))
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("LLM CONNECTION TEST - ERROR\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"❌ Error: {e}\n\n")
        f.write("Full traceback:\n")
        f.write(traceback.format_exc())

# Save JSON result
with open(json_file, 'w', encoding='utf-8') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(f"Test complete! Results:")
print(f"  Text: {output_file}")
print(f"  JSON: {json_file}")


