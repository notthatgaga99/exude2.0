"""
Check test status and write to file
"""

import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

output_file = Path("status_check.txt")

with open(output_file, 'w', encoding='utf-8') as f:
    f.write("=" * 70 + "\n")
    f.write("TEST STATUS CHECK\n")
    f.write(f"Time: {datetime.now()}\n")
    f.write("=" * 70 + "\n\n")
    
    # Check output files
    f.write("Output Files:\n")
    f.write("-" * 70 + "\n")
    for fname in ["test_execution_output.txt", "test_execution.log", "test_execution_live.txt"]:
        fpath = Path(fname)
        if fpath.exists():
            size = fpath.stat().st_size
            mtime = datetime.fromtimestamp(fpath.stat().st_mtime)
            f.write(f"✅ {fname} - {size:,} bytes, modified: {mtime}\n")
        else:
            f.write(f"❌ {fname} - Not found\n")
    
    f.write("\n")
    
    # Check recorded_responses
    resp_dir = Path("recorded_responses")
    if resp_dir.exists():
        f.write("Recorded Responses:\n")
        f.write("-" * 70 + "\n")
        json_files = list(resp_dir.glob("*.json"))
        f.write(f"✅ Found {len(json_files)} JSON files\n\n")
        
        if json_files:
            f.write("Files:\n")
            for json_file in sorted(json_files)[:10]:
                size = json_file.stat().st_size
                mtime = datetime.fromtimestamp(json_file.stat().st_mtime)
                f.write(f"  - {json_file.name} ({size:,} bytes, {mtime.strftime('%H:%M:%S')})\n")
            
            if len(json_files) > 10:
                f.write(f"  ... and {len(json_files) - 10} more\n")
            
            # Check for summary files
            all_file = resp_dir / "all_recorded_responses.json"
            if all_file.exists():
                f.write(f"\n✅ Complete dataset: {all_file.name}\n")
            
            md_file = resp_dir / "query_responses_report.md"
            if md_file.exists():
                f.write(f"✅ Markdown report: {md_file.name}\n")
        else:
            f.write("  No JSON files yet\n")
    else:
        f.write("❌ recorded_responses directory not found\n")
    
    f.write("\n")
    f.write("=" * 70 + "\n")
    f.write("SUMMARY\n")
    f.write("=" * 70 + "\n")
    
    if resp_dir.exists():
        count = len(list(resp_dir.glob("*.json")))
        f.write(f"Total responses: {count}/26\n")
        if count >= 26:
            f.write("✅ All tests complete!\n")
        elif count > 0:
            f.write(f"⏳ {26 - count} tests remaining\n")
        else:
            f.write("⏳ Tests may still be running or not started\n")
    else:
        f.write("⏳ Tests may not have started yet\n")

print(f"Status check complete! Results in: {output_file}")




