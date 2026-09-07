"""
Run Full Software Stack Test - Explicit Output Version
"""

import sys
import subprocess
from pathlib import Path

# Change to training directory
training_dir = Path(__file__).parent
script_path = training_dir / "test_full_software_stack.py"

print("=" * 80)
print("RUNNING FULL SOFTWARE STACK TEST")
print("=" * 80)
print()
print(f"Script: {script_path}")
print(f"Directory: {training_dir}")
print()

# Run the test
result = subprocess.run(
    [sys.executable, str(script_path)],
    cwd=str(training_dir),
    capture_output=True,
    text=True,
    encoding='utf-8'
)

# Print output
print("STDOUT:")
print(result.stdout)
print()
print("STDERR:")
print(result.stderr)
print()
print(f"Exit Code: {result.returncode}")

# Check for output files
log_file = training_dir / "full_stack_test_log.txt"
results_file = training_dir / "full_stack_test_results.json"

print()
print("Checking output files...")
if log_file.exists():
    print(f"✅ Log file exists: {log_file}")
    print(f"   Size: {log_file.stat().st_size} bytes")
    print()
    print("Last 50 lines of log:")
    print("-" * 80)
    with open(log_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        for line in lines[-50:]:
            print(line.rstrip())
else:
    print(f"❌ Log file not found: {log_file}")

if results_file.exists():
    print(f"✅ Results file exists: {results_file}")
    print(f"   Size: {results_file.stat().st_size} bytes")
else:
    print(f"❌ Results file not found: {results_file}")




