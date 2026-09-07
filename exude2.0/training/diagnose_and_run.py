"""Diagnose issues and run tests with full error capture"""
import sys
import traceback
from pathlib import Path

# Create diagnostic log
diag_file = Path(__file__).parent / "diagnostic_log.txt"
diag_file.write_text("", encoding='utf-8')

def log(msg):
    with open(diag_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()
    print(msg)

log("=" * 70)
log("DIAGNOSTIC TEST")
log("=" * 70)
log("")

# Test 1: Python path
log("Test 1: Python and paths...")
log(f"Python version: {sys.version}")
log(f"Python path: {sys.executable}")
log(f"Current directory: {Path.cwd()}")
log("")

# Test 2: Imports
log("Test 2: Testing imports...")
try:
    sys.path.insert(0, str(Path(__file__).parent.parent))
    log("✅ Path added")
    
    from shared.config import get_config
    log("✅ Config import works")
    
    config = get_config()
    log("✅ Config loaded")
    
    from shared.llm.eli_client import get_eli_client
    log("✅ ELI client import works")
    
    eli = get_eli_client(config)
    log(f"✅ ELI client created: {eli.model}")
    
except Exception as e:
    log(f"❌ Import error: {e}")
    log(traceback.format_exc())
    sys.exit(1)

log("")

# Test 3: Connection
log("Test 3: Testing LLM connection...")
try:
    models = eli.list_models()
    log(f"✅ Connection works! Got {len(models)} models")
except Exception as e:
    log(f"❌ Connection failed: {e}")
    log(traceback.format_exc())
    sys.exit(1)

log("")

# Test 4: One query
log("Test 4: Testing one query...")
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    log(f"✅ Loaded {len(suite.query_cases)} queries")
    
    first_query = suite.query_cases[0]
    log(f"Testing query: {first_query.query_id}")
    log(f"Query: {first_query.query[:80]}...")
    
    import time
    start = time.time()
    response = eli.generate_text(
        prompt=first_query.query,
        system_prompt=f"You are a security analyst. {first_query.expected_behavior}",
        temperature=0.1,
        max_tokens=512
    )
    elapsed = time.time() - start
    
    log(f"✅ Got response in {elapsed:.1f}s")
    log(f"Response length: {len(response)} chars")
    log(f"Preview: {response[:200]}...")
    
except Exception as e:
    log(f"❌ Query test failed: {e}")
    log(traceback.format_exc())
    sys.exit(1)

log("")
log("=" * 70)
log("✅ ALL TESTS PASSED - READY TO RUN ALL 26 QUERIES")
log("=" * 70)
log("")
log("Diagnostic complete. Check: diagnostic_log.txt")





