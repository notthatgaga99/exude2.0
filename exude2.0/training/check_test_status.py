"""
Quick check of test execution status
"""

import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("TEST EXECUTION STATUS CHECK")
print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 70)
print()

# Check output files
files_to_check = [
    "test_execution_output.txt",
    "test_execution.log",
    "test_execution_live.txt"
]

print("Checking output files...")
print("-" * 70)
found_files = []
for fname in files_to_check:
    fpath = Path(fname)
    if fpath.exists():
        size = fpath.stat().st_size
        mtime = datetime.fromtimestamp(fpath.stat().st_mtime)
        print(f"✅ {fname}")
        print(f"   Size: {size:,} bytes")
        print(f"   Modified: {mtime.strftime('%Y-%m-%d %H:%M:%S')}")
        found_files.append(fpath)
    else:
        print(f"⚠️  {fname} - Not found")

print()

# Check recorded_responses
resp_dir = Path("recorded_responses")
if resp_dir.exists():
    print("Checking recorded_responses directory...")
    print("-" * 70)
    json_files = list(resp_dir.glob("*.json"))
    print(f"✅ Found {len(json_files)} response files")
    
    if json_files:
        print("\nResponse files:")
        for f in sorted(json_files)[:10]:
            size = f.stat().st_size
            mtime = datetime.fromtimestamp(f.stat().st_mtime)
            print(f"  - {f.name} ({size:,} bytes, {mtime.strftime('%H:%M:%S')})")
        if len(json_files) > 10:
            print(f"  ... and {len(json_files) - 10} more")
        
        # Check for complete dataset
        all_file = resp_dir / "all_recorded_responses.json"
        if all_file.exists():
            print(f"\n✅ Complete dataset: {all_file.name}")
        
        # Check for markdown report
        md_file = resp_dir / "query_responses_report.md"
        if md_file.exists():
            print(f"✅ Markdown report: {md_file.name}")
    else:
        print("  No response files yet")
else:
    print("⚠️  recorded_responses directory not found")

print()

# Summary
print("=" * 70)
print("SUMMARY")
print("=" * 70)

if found_files or (resp_dir.exists() and len(list(resp_dir.glob("*.json"))) > 0):
    print("✅ Tests are running or have completed")
    if resp_dir.exists():
        count = len(list(resp_dir.glob("*.json")))
        print(f"   {count} responses recorded so far")
        if count >= 26:
            print("   ✅ All 26 tests appear to be complete!")
        else:
            print(f"   ⏳ {26 - count} tests remaining")
else:
    print("⚠️  No test output found yet")
    print("   Tests may still be initializing or running")

print()
print("To see detailed progress, check the output files above")
print("=" * 70)




