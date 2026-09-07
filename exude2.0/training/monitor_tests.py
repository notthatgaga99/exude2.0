"""
Monitor test execution progress
"""

import sys
import time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TEST EXECUTION MONITOR")
print("=" * 70)
print()

# Check if tests are running
output_file = Path("test_run_output.txt")
log_file = Path("test_execution.log")
resp_dir = Path("recorded_responses")

print("Checking test status...")
print("-" * 70)

# Check output file
if output_file.exists():
    size = output_file.stat().st_size
    mtime = datetime.fromtimestamp(output_file.stat().st_mtime)
    print(f"✅ Output file found: {size:,} bytes")
    print(f"   Last modified: {mtime.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Read last few lines
    try:
        with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            if lines:
                print(f"\nLast 10 lines:")
                for line in lines[-10:]:
                    print(f"  {line.rstrip()}")
    except:
        pass
else:
    print("⚠️  Output file not found yet")

print()

# Check recorded responses
if resp_dir.exists():
    json_files = list(resp_dir.glob("*.json"))
    print(f"✅ Recorded responses: {len(json_files)}/26")
    
    if json_files:
        print("\nRecent files:")
        for f in sorted(json_files, key=lambda x: x.stat().st_mtime, reverse=True)[:5]:
            mtime = datetime.fromtimestamp(f.stat().st_mtime)
            size = f.stat().st_size
            print(f"  - {f.name} ({size:,} bytes, {mtime.strftime('%H:%M:%S')})")
else:
    print("⚠️  recorded_responses directory not found yet")

print()
print("=" * 70)
print("Monitor will check every 30 seconds...")
print("Press Ctrl+C to stop")
print("=" * 70)

# Monitor loop
try:
    while True:
        time.sleep(30)
        
        # Check progress
        if resp_dir.exists():
            count = len(list(resp_dir.glob("*.json")))
            print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Progress: {count}/26 responses")
            
            if count >= 26:
                print("✅ All tests complete!")
                break
except KeyboardInterrupt:
    print("\n\nMonitoring stopped")

print("\nFinal status:")
if resp_dir.exists():
    count = len(list(resp_dir.glob("*.json")))
    print(f"Total responses: {count}/26")




