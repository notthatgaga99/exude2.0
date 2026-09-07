"""
Run High-Performance Test with Explicit File Output
"""

import sys
import subprocess
import time
from pathlib import Path

training_dir = Path(__file__).parent
script_path = training_dir / "test_high_performance_stack.py"
output_file = training_dir / "hp_test_live_output.txt"
results_file = training_dir / "high_performance_test_results.json"

print("=" * 80)
print("RUNNING HIGH-PERFORMANCE TEST")
print("=" * 80)
print()
print(f"Script: {script_path}")
print(f"Output will be written to: {output_file}")
print()

# Clear output file
if output_file.exists():
    output_file.unlink()

# Run the test
try:
    with open(output_file, 'w', encoding='utf-8') as f:
        process = subprocess.Popen(
            [sys.executable, str(script_path)],
            cwd=str(training_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            bufsize=1
        )
        
        # Write output in real-time
        for line in process.stdout:
            line_text = line
            print(line_text.rstrip())
            f.write(line_text)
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
if results_file.exists():
    print()
    print("=" * 80)
    print("RESULTS SUMMARY")
    print("=" * 80)
    import json
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
        
        summary = results.get('summary', {})
        print(f"Total Tests: {summary.get('total_tests', 0)}")
        print(f"Successful: {summary.get('successful', 0)} ({summary.get('success_rate', 0)*100:.1f}%)")
        print(f"Average Response Time: {summary.get('avg_response_time', 0):.1f}s")
        print(f"Average Quality Score: {summary.get('avg_quality_score', 0):.2f}")
        print(f"Cache Hits: {summary.get('cache_hits', 0)}")
        print()
        
        # Show test details
        tests = results.get('tests', [])
        for test in tests:
            if test.get('success'):
                print(f"✅ {test['query_id']}: {test['response_time']:.1f}s | Quality: {test.get('quality_score', 0):.2f} | {test['response_length']} chars")
            else:
                print(f"❌ {test['query_id']}: {test.get('error', 'Unknown error')}")
else:
    print()
    print("Results file not created yet - test may still be running or encountered an error")
    print(f"Check: {output_file} for details")




