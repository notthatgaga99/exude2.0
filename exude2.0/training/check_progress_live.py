"""Check progress of 26-query test execution"""
import time
from pathlib import Path

output_file = Path(__file__).parent / "test_execution_output.txt"
results_file = Path(__file__).parent / "all_26_queries_results.json"

print("=" * 70)
print("CHECKING TEST PROGRESS")
print("=" * 70)
print()

# Check output file
if output_file.exists():
    with open(output_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    print(f"✅ Test execution in progress")
    print(f"   Output file: {len(lines)} lines")
    print()
    
    # Show last 20 lines
    print("Recent progress:")
    print("-" * 70)
    for line in lines[-20:]:
        print(line.rstrip())
    print("-" * 70)
    
    # Count completed queries
    completed = sum(1 for line in lines if "[1/26]" in line or "[2/26]" in line or "[3/26]" in line or "[4/26]" in line or "[5/26]" in line or "[6/26]" in line or "[7/26]" in line or "[8/26]" in line or "[9/26]" in line or "[10/26]" in line or "[11/26]" in line or "[12/26]" in line or "[13/26]" in line or "[14/26]" in line or "[15/26]" in line or "[16/26]" in line or "[17/26]" in line or "[18/26]" in line or "[19/26]" in line or "[20/26]" in line or "[21/26]" in line or "[22/26]" in line or "[23/26]" in line or "[24/26]" in line or "[25/26]" in line or "[26/26]" in line)
    
    # Better way - count query IDs
    query_ids_found = set()
    for line in lines:
        for i in range(1, 27):
            if f"[{i}/26]" in line:
                # Extract query ID
                if "query_id" in line.lower() or any(qid in line for qid in ["TECH", "NORM", "BAD", "UNREAL", "EDGE", "CTX"]):
                    query_ids_found.add(i)
    
    if query_ids_found:
        print(f"\n   Progress: {len(query_ids_found)}/26 queries processed")
    else:
        # Count by looking for query patterns
        count = 0
        for line in lines:
            if any(marker in line for marker in ["TECH001", "NORM001", "BAD001", "UNREAL001", "EDGE001", "CTX001"]):
                count += 1
        if count > 0:
            print(f"\n   Estimated progress: ~{count} queries started")
    
else:
    print("⏳ Test execution starting...")
    print("   Output file not created yet")

# Check results file
print()
if results_file.exists():
    import json
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    queries = results.get('queries', [])
    print(f"✅ Results file found!")
    print(f"   Queries completed: {len(queries)}/26")
    
    if len(queries) == 26:
        summary = results.get('summary', {})
        readiness = results.get('readiness', {})
        
        print()
        print("=" * 70)
        print("TEST COMPLETE!")
        print("=" * 70)
        print(f"Success Rate: {summary.get('success_rate', 0):.1%}")
        print(f"Average Quality: {summary.get('average_quality', 0):.2f}")
        print(f"Readiness Score: {readiness.get('score', 0):.1%}")
        print(f"Status: {readiness.get('status', 'UNKNOWN')}")
        print()
        
        if readiness.get('status') == 'READY':
            print("✅ PRODUCT IS READY TO MOVE AHEAD!")
        else:
            print(f"⚠️  Status: {readiness.get('status')}")
    else:
        print(f"   ⏳ Still running... {26 - len(queries)} queries remaining")
else:
    print("⏳ Results file not created yet")

print()
print("=" * 70)
print("To see full progress, check: test_execution_output.txt")
print("=" * 70)





