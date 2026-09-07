"""Analyze response quality from the test results"""
import json
from pathlib import Path
from collections import Counter

results_file = Path(__file__).parent / "queries_results.json"

if not results_file.exists():
    print("❌ Results file not found")
    exit(1)

with open(results_file, 'r', encoding='utf-8') as f:
    results = json.load(f)

print("=" * 70)
print("RESPONSE QUALITY ANALYSIS")
print("=" * 70)
print()

queries = results.get('queries', [])
successful = [q for q in queries if q.get('status') == 'success']

print(f"Total Queries: {len(queries)}")
print(f"Successful: {len(successful)} ({len(successful)/len(queries)*100:.1f}%)")
print()

# Response length analysis
response_lengths = [q.get('response_length', 0) for q in successful]
avg_length = sum(response_lengths) / len(response_lengths) if response_lengths else 0
min_length = min(response_lengths) if response_lengths else 0
max_length = max(response_lengths) if response_lengths else 0

print("Response Length Analysis:")
print(f"  Average: {avg_length:.0f} chars")
print(f"  Min: {min_length} chars")
print(f"  Max: {max_length} chars")
print()

# Response time analysis
response_times = [q.get('response_time', 0) for q in successful]
avg_time = sum(response_times) / len(response_times) if response_times else 0
min_time = min(response_times) if response_times else 0
max_time = max(response_times) if response_times else 0

print("Response Time Analysis:")
print(f"  Average: {avg_time:.1f}s")
print(f"  Min: {min_time:.1f}s")
print(f"  Max: {max_time:.1f}s")
print()

# Quality assessment by query type
print("=" * 70)
print("QUALITY BY QUERY TYPE")
print("=" * 70)
print()

by_type = {}
for q in successful:
    qtype = q.get('query_type', 'unknown')
    if qtype not in by_type:
        by_type[qtype] = {
            'count': 0,
            'lengths': [],
            'times': [],
            'samples': []
        }
    by_type[qtype]['count'] += 1
    by_type[qtype]['lengths'].append(q.get('response_length', 0))
    by_type[qtype]['times'].append(q.get('response_time', 0))
    if len(by_type[qtype]['samples']) < 2:  # Keep 2 samples per type
        by_type[qtype]['samples'].append({
            'id': q.get('query_id'),
            'preview': q.get('response_preview', '')[:200]
        })

for qtype, stats in sorted(by_type.items()):
    avg_len = sum(stats['lengths']) / len(stats['lengths']) if stats['lengths'] else 0
    avg_t = sum(stats['times']) / len(stats['times']) if stats['times'] else 0
    
    print(f"{qtype.upper()}:")
    print(f"  Count: {stats['count']}")
    print(f"  Avg Length: {avg_len:.0f} chars")
    print(f"  Avg Time: {avg_t:.1f}s")
    print()
    
    # Show sample responses
    for sample in stats['samples']:
        print(f"  Sample ({sample['id']}):")
        print(f"    {sample['preview']}...")
        print()

# Quality indicators
print("=" * 70)
print("QUALITY INDICATORS")
print("=" * 70)
print()

# Check for substantive responses
substantive = [q for q in successful if q.get('response_length', 0) > 500]
print(f"Substantive responses (>500 chars): {len(substantive)}/{len(successful)} ({len(substantive)/len(successful)*100:.1f}%)")

# Check for very short responses (might be incomplete)
short = [q for q in successful if q.get('response_length', 0) < 300]
if short:
    print(f"⚠️  Short responses (<300 chars): {len(short)}")
    for q in short[:3]:
        print(f"   - {q.get('query_id')}: {q.get('response_length')} chars")

# Check response content quality
print()
print("Response Content Quality:")
quality_indicators = {
    'provides_examples': 0,
    'gives_recommendations': 0,
    'explains_concepts': 0,
    'asks_for_clarification': 0
}

for q in successful:
    preview = q.get('response_preview', '').lower()
    if any(word in preview for word in ['example', 'sample', 'code']):
        quality_indicators['provides_examples'] += 1
    if any(word in preview for word in ['recommend', 'suggest', 'should', 'fix']):
        quality_indicators['gives_recommendations'] += 1
    if any(word in preview for word in ['explain', 'understand', 'concept', 'what is']):
        quality_indicators['explains_concepts'] += 1
    if any(word in preview for word in ['clarify', 'specify', 'need more', 'provide']):
        quality_indicators['asks_for_clarification'] += 1

for indicator, count in quality_indicators.items():
    pct = count / len(successful) * 100 if successful else 0
    print(f"  {indicator.replace('_', ' ').title()}: {count}/{len(successful)} ({pct:.1f}%)")

print()
print("=" * 70)
print("OVERALL ASSESSMENT")
print("=" * 70)
print()

# Calculate overall quality score
quality_score = 0.0

# Success rate (40%)
if len(successful) == len(queries):
    quality_score += 0.4
    print("✅ Success Rate: 100% (Perfect)")
elif len(successful) / len(queries) >= 0.9:
    quality_score += 0.35
    print("✅ Success Rate: ≥90% (Excellent)")
elif len(successful) / len(queries) >= 0.8:
    quality_score += 0.3
    print("✅ Success Rate: ≥80% (Good)")

# Response length (30%)
if avg_length >= 1500:
    quality_score += 0.3
    print("✅ Response Length: Excellent (≥1500 chars avg)")
elif avg_length >= 1000:
    quality_score += 0.25
    print("✅ Response Length: Good (≥1000 chars avg)")
elif avg_length >= 500:
    quality_score += 0.2
    print("⚠️  Response Length: Adequate (≥500 chars avg)")

# Response time (20%)
if avg_time <= 20:
    quality_score += 0.2
    print("✅ Response Time: Good (≤20s avg)")
elif avg_time <= 30:
    quality_score += 0.15
    print("✅ Response Time: Acceptable (≤30s avg)")

# Content quality (10%)
if quality_indicators['gives_recommendations'] / len(successful) >= 0.7:
    quality_score += 0.1
    print("✅ Content Quality: Provides recommendations")

print()
print(f"Overall Quality Score: {quality_score:.1%}")

if quality_score >= 0.9:
    print("✅✅✅ EXCELLENT - Responses are on par and refined!")
elif quality_score >= 0.8:
    print("✅✅ VERY GOOD - Responses are on par")
elif quality_score >= 0.7:
    print("✅ GOOD - Responses are mostly on par, minor improvements possible")
else:
    print("⚠️  NEEDS IMPROVEMENT - Responses need refinement")

print()
print("=" * 70)




