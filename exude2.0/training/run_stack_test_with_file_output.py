"""
Run Full Stack Test - Explicit File Output
"""

import sys
import subprocess
import time
from pathlib import Path

training_dir = Path(__file__).parent
script_path = training_dir / "test_complete_stack_simple.py"
output_file = training_dir / "stack_test_live_output.txt"

print(f"Running full stack test...")
print(f"Output will be written to: {output_file}")
print()

# Clear output file
if output_file.exists():
    output_file.unlink()

# Run the test and capture output
try:
    process = subprocess.Popen(
        [sys.executable, str(script_path)],
        cwd=str(training_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding='utf-8',
        bufsize=1
    )
    
    # Write output to file in real-time
    with open(output_file, 'w', encoding='utf-8') as f:
        for line in process.stdout:
            print(line.rstrip())
            f.write(line)
            f.flush()
    
    process.wait()
    
    print()
    print(f"Test completed with exit code: {process.returncode}")
    print(f"Full output saved to: {output_file}")
    
except Exception as e:
    print(f"Error running test: {e}")
    import traceback
    traceback.print_exc()

# Check for results file
results_file = training_dir / "complete_stack_test_results.json"
if results_file.exists():
    print(f"Results file created: {results_file}")
    import json
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
        print()
        print("SUMMARY:")
        print(f"  Total Tests: {results.get('summary', {}).get('total_tests', 0)}")
        print(f"  Successful: {results.get('summary', {}).get('successful', 0)}")
        print(f"  RAG Available: {results.get('summary', {}).get('rag_available', False)}")
        print(f"  Validation Available: {results.get('summary', {}).get('validation_available', False)}")
else:
    print("Results file not created yet")




