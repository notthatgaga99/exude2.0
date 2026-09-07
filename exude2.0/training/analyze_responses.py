"""Analyze the responses and check quality"""
import json
from pathlib import Path

results_file = Path(__file__).parent / "queries_results.json"

if not results_file.exists():
    print("❌ Results file not found. Run the queries first.")
    exit(1)

with open(results_file, 'r', encoding='utf-8') as f:
    results = json.load(f)

print("=" * 70)
print("RESPONSE ANALYSIS")
print("=" * 70)
print()

queries = results.get('queries', [])
successful = [q for q in queries if q.get('status') == 'success']
errors = [q for q in queries if q.get('status') == 'error']

print(f"Total Queries: {len(queries)}")
print(f"Successful: {len(successful)}")
print(f"Errors: {len(errors)}")
print()

# Analyze response quality
print("=" * 70)
print("RESPONSE QUALITY ANALYSIS")
print("=" * 70)
print()

for i, query in enumerate(successful[:5], 1):  # Show first 5
    print(f"{i}. {query['query_id']} ({query['query_type']})")
    print(f"   Response length: {query.get('response_length', 0)} chars")
    print(f"   Response time: {query.get('response_time', 0):.1f}s")
    
    response_preview = query.get('response_preview', '')
    full_response = query.get('full_response', response_preview)
    
    if full_response:
        print(f"   Preview: {full_response[:200]}...")
        
        # Check if it's the error message
        if "completions" in full_response.lower() and len(full_response) < 100:
            print(f"   ⚠️  WARNING: Response appears to be an error message, not actual content")
    else:
        print(f"   ⚠️  No full response saved")
    
    print()

# Check for EDGE003 (query 20)
edge003 = next((q for q in queries if q.get('query_id') == 'EDGE003'), None)
if edge003:
    print("=" * 70)
    print("QUERY 20 (EDGE003) - SPECIAL CASE")
    print("=" * 70)
    print(f"Status: {edge003.get('status')}")
    if edge003.get('status') == 'error':
        print(f"Error: {edge003.get('error', 'Unknown')[:200]}")
        print()
        print("⚠️  This query was blocked by Cloudflare because it contains SQL injection code.")
        print("   The query has been sanitized in the test suite to avoid this issue.")
    print()

# Summary
print("=" * 70)
print("SUMMARY")
print("=" * 70)
print()

# Check response quality
short_responses = [q for q in successful if q.get('response_length', 0) < 100]
if short_responses:
    print(f"⚠️  {len(short_responses)} queries have very short responses (<100 chars)")
    print("   This might indicate response parsing issues")
    print()

# Check for "completions" error message
completions_errors = [q for q in successful if 'completions' in q.get('response_preview', '').lower()]
if completions_errors:
    print(f"⚠️  {len(completions_errors)} queries show 'completions' message")
    print("   This indicates response parsing needs fixing")
    print()

print("✅ Analysis complete!")
print()
print("Next steps:")
print("1. Check if responses are being parsed correctly")
print("2. Verify full responses are saved")
print("3. Review response quality")




