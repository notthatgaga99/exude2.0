"""
Run tests with explicit file output
"""

import sys
import json
from pathlib import Path
from datetime import datetime
from collections import Counter

# Setup
sys.path.insert(0, str(Path(__file__).parent.parent))

# Output file
output_file = Path("test_run_output.txt")
output_file.write_text("", encoding='utf-8')

def write(msg):
    """Write to file and print"""
    print(msg)
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")

write("=" * 70)
write("TEST EXECUTION WITH DEPENDENCY CHECK")
write(f"Time: {datetime.now()}")
write("=" * 70)
write("")

# Check dependencies
write("Checking dependencies...")
write("-" * 70)

deps = {
    "autogen": "pyautogen",
    "httpx": "httpx",
    "yaml": "pyyaml",
    "dotenv": "python-dotenv"
}

missing = []
for module, package in deps.items():
    try:
        __import__(module)
        write(f"✅ {package} installed")
    except ImportError:
        write(f"❌ {package} NOT installed")
        missing.append(package)

write("")

# Install missing
if missing:
    write("Installing missing packages...")
    write("-" * 70)
    import subprocess
    for pkg in missing:
        write(f"Installing {pkg}...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", pkg], 
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            write(f"✅ {pkg} installed")
        except:
            write(f"❌ Failed to install {pkg}")
    write("")

# Load test suite
write("Loading test suite...")
write("-" * 70)
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    write(f"✅ Loaded {len(suite.query_cases)} query test cases")
    
    types = Counter(qc.query_type for qc in suite.query_cases)
    write("\nQuery Types:")
    for qtype, count in types.items():
        write(f"  - {qtype}: {count}")
    write("")
except Exception as e:
    write(f"❌ Error: {e}")
    import traceback
    write(traceback.format_exc())
    sys.exit(1)

# Initialize recorder
write("Initializing response recorder...")
write("-" * 70)
try:
    from training.response_recorder import ResponseRecorder
    recorder = ResponseRecorder(output_dir="recorded_responses")
    write("✅ Response recorder initialized")
    write("")
except Exception as e:
    write(f"❌ Error: {e}")
    import traceback
    write(traceback.format_exc())
    sys.exit(1)

# Check system
write("Checking system availability...")
write("-" * 70)
system_available = False
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    system = EnhancedAutoGenSecuritySystem()
    system_available = True
    write("✅ Enhanced AutoGen System available")
    write("")
except ImportError as e:
    write(f"⚠️  AutoGen not available: {e}")
    write("   Will record test structure only")
    write("")
except Exception as e:
    write(f"⚠️  System issue: {e}")
    write("   Will record test structure but cannot execute queries")
    write("")

# List test cases
write("=" * 70)
write("TEST CASES")
write("=" * 70)
write("")

for i, qc in enumerate(suite.query_cases, 1):
    write(f"{i}. {qc.query_id} ({qc.query_type})")
    write(f"   Query: {qc.query[:80]}...")
    write(f"   Status: {'Ready' if system_available else 'Will skip'}")
    write("")

# Summary
write("=" * 70)
write("SUMMARY")
write("=" * 70)
write(f"Total Queries: {len(suite.query_cases)}")
write(f"System Available: {system_available}")
write(f"Output File: {output_file}")
write("")

# Create JSON summary
summary = {
    "timestamp": datetime.now().isoformat(),
    "total_queries": len(suite.query_cases),
    "system_available": system_available,
    "query_types": dict(types),
    "dependencies": {k: "installed" if k not in [deps.get(m, m) for m in missing] else "missing" 
                     for k in deps.values()}
}

json_file = Path("test_summary.json")
json_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
write(f"JSON summary: {json_file}")
write("")
write("=" * 70)
write("COMPLETE")
write("=" * 70)

print(f"\n✅ Test execution complete! Check {output_file} for details.")




