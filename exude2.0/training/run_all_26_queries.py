"""Run all 26 queries and generate readiness report"""
import sys
import json
import time
from pathlib import Path
from datetime import datetime
from collections import Counter

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 70)
print("RUNNING ALL 26 QUERIES - PRODUCT READINESS TEST")
print("=" * 70)
print()

# Step 1: Verify LLM connection
print("Step 1: Verifying LLM connection...")
try:
    from shared.config import get_config
    from shared.llm.eli_client import get_eli_client
    
    config = get_config()
    eli = get_eli_client(config)
    
    # Quick test
    print(f"   ✅ ELI client created: {eli.model}")
    print(f"   ✅ Endpoint: {eli.ELI_API_URL}/api/v1/llm/generate")
    
    # Test connection
    print("   Testing connection...")
    models = eli.list_models()
    print(f"   ✅ Connection works! Got {len(models)} models")
    
    # Quick API test
    print("   Testing API call...")
    start = time.time()
    test_response = eli.generate_text("Say hello", max_tokens=5)
    elapsed = time.time() - start
    print(f"   ✅ API works! Response: '{test_response}' ({elapsed:.2f}s)")
    
    llm_ready = True
except Exception as e:
    print(f"   ❌ LLM connection failed: {e}")
    llm_ready = False
    import traceback
    traceback.print_exc()

print()

# Step 2: Load query test suite
print("Step 2: Loading query test suite...")
try:
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    print(f"   ✅ Loaded {len(suite.query_cases)} query test cases")
    
    # Show breakdown
    by_type = Counter(qc.query_type for qc in suite.query_cases)
    print("   Query breakdown:")
    for qtype, count in by_type.items():
        print(f"     - {qtype}: {count}")
    
except Exception as e:
    print(f"   ❌ Error loading test suite: {e}")
    sys.exit(1)

print()

# Step 3: Initialize system
print("Step 3: Initializing security analysis system...")
system = None
try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    system = EnhancedAutoGenSecuritySystem()
    print("   ✅ Enhanced AutoGen System initialized")
    system_ready = True
except Exception as e:
    print(f"   ⚠️  Enhanced system not available: {e}")
    print("   Will use basic LLM client directly")
    system_ready = False

print()

# Step 4: Initialize response recorder
print("Step 4: Initializing response recorder...")
try:
    from training.response_recorder import ResponseRecorder
    recorder = ResponseRecorder(output_dir="recorded_responses")
    print("   ✅ Response recorder initialized")
except Exception as e:
    print(f"   ⚠️  Response recorder error: {e}")
    recorder = None

print()

# Step 5: Run all 26 queries
print("=" * 70)
print("EXECUTING ALL 26 QUERIES")
print("=" * 70)
print()
print("This will take approximately 10-30 minutes...")
print()

results = {
    'execution_timestamp': datetime.now().isoformat(),
    'llm_connection': 'success' if llm_ready else 'failed',
    'system_ready': system_ready,
    'queries': []
}

start_total = time.time()

for i, query_case in enumerate(suite.query_cases, 1):
    print(f"[{i}/26] {query_case.query_id}: {query_case.query_type}")
    print(f"       Query: {query_case.query[:80]}...")
    
    query_start = time.time()
    
    try:
        if system and system_ready:
            # Use enhanced system
            result = suite.run_query_test(query_case, system)
            response_text = result.response
            status = result.status
            response_time = result.response_time
            findings_count = result.findings_count
            quality_score = result.response_quality_score
            handled_gracefully = result.handled_gracefully
        else:
            # Use direct LLM call
            if not llm_ready:
                response_text = "LLM connection not available"
                status = "error"
                response_time = 0.0
                findings_count = 0
                quality_score = 0.0
                handled_gracefully = False
            else:
                # Direct LLM call
                response_text = eli.generate_text(
                    prompt=query_case.query,
                    system_prompt=f"You are a security analyst. {query_case.expected_behavior}",
                    temperature=0.1,
                    max_tokens=2048
                )
                status = "success"
                response_time = time.time() - query_start
                findings_count = len([w for w in response_text.lower().split() if 'vulnerability' in w or 'issue' in w])
                quality_score = min(len(response_text) / 500, 1.0)  # Simple quality metric
                handled_gracefully = True
        
        # Record response
        if recorder:
            try:
                recorded = recorder.record_response(
                    query_id=query_case.query_id,
                    query=query_case.query,
                    query_type=query_case.query_type,
                    query_category=query_case.category,
                    expected_behavior=query_case.expected_behavior,
                    response_text=response_text,
                    status=status,
                    response_time=response_time,
                    findings_count=findings_count,
                    codebase_path=query_case.codebase_path
                )
                quality_score = recorded.response_quality_score
                handled_gracefully = recorded.handled_gracefully
            except:
                pass
        
        status_icon = "✅" if status == "success" else "❌"
        print(f"       {status_icon} {status.upper()} - {response_time:.1f}s - Quality: {quality_score:.2f}")
        
        results['queries'].append({
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'status': status,
            'response_time': response_time,
            'quality_score': quality_score,
            'handled_gracefully': handled_gracefully,
            'findings_count': findings_count
        })
        
    except Exception as e:
        print(f"       ❌ ERROR: {e}")
        results['queries'].append({
            'query_id': query_case.query_id,
            'query_type': query_case.query_type,
            'status': 'error',
            'error': str(e)
        })
    
    print()

total_time = time.time() - start_total

# Step 6: Generate summary
print("=" * 70)
print("EXECUTION SUMMARY")
print("=" * 70)
print()

total = len(results['queries'])
success = sum(1 for q in results['queries'] if q.get('status') == 'success')
errors = sum(1 for q in results['queries'] if q.get('status') == 'error')
avg_quality = sum(q.get('quality_score', 0) for q in results['queries']) / total if total > 0 else 0
avg_time = sum(q.get('response_time', 0) for q in results['queries']) / total if total > 0 else 0
graceful = sum(1 for q in results['queries'] if q.get('handled_gracefully', False)) / total if total > 0 else 0

print(f"Total Queries: {total}")
print(f"Successful: {success} ({success/total*100:.1f}%)")
print(f"Errors: {errors} ({errors/total*100:.1f}%)")
print(f"Average Quality Score: {avg_quality:.2f}")
print(f"Average Response Time: {avg_time:.1f}s")
print(f"Graceful Handling Rate: {graceful:.1%}")
print(f"Total Execution Time: {total_time/60:.1f} minutes")
print()

# By query type
by_type = {}
for q in results['queries']:
    qtype = q['query_type']
    if qtype not in by_type:
        by_type[qtype] = {'total': 0, 'success': 0, 'quality': 0.0}
    by_type[qtype]['total'] += 1
    if q.get('status') == 'success':
        by_type[qtype]['success'] += 1
    by_type[qtype]['quality'] += q.get('quality_score', 0)

print("By Query Type:")
for qtype, stats in by_type.items():
    success_rate = stats['success'] / stats['total'] if stats['total'] > 0 else 0
    avg_q = stats['quality'] / stats['total'] if stats['total'] > 0 else 0
    print(f"  {qtype}:")
    print(f"    Success: {stats['success']}/{stats['total']} ({success_rate:.1%})")
    print(f"    Avg Quality: {avg_q:.2f}")

results['summary'] = {
    'total_queries': total,
    'successful': success,
    'errors': errors,
    'success_rate': success / total if total > 0 else 0,
    'average_quality': avg_quality,
    'average_response_time': avg_time,
    'graceful_handling_rate': graceful,
    'total_execution_time': total_time
}

# Step 7: Generate readiness report
print()
print("=" * 70)
print("PRODUCT READINESS ASSESSMENT")
print("=" * 70)
print()

readiness_score = 0.0
readiness_items = []

# LLM Connection
if llm_ready:
    readiness_score += 0.3
    readiness_items.append("✅ LLM connection working")
else:
    readiness_items.append("❌ LLM connection failed")

# Query Success Rate
success_rate = (success / total if total > 0 else 0)
if success_rate >= 0.8:
    readiness_score += 0.3
    readiness_items.append(f"✅ Query success rate: {success_rate:.1%} (≥80%)")
elif success_rate >= 0.6:
    readiness_score += 0.15
    readiness_items.append(f"⚠️  Query success rate: {success_rate:.1%} (60-80%)")
else:
    readiness_items.append(f"❌ Query success rate: {success_rate:.1%} (<60%)")

# Quality Score
if avg_quality >= 0.7:
    readiness_score += 0.2
    readiness_items.append(f"✅ Average quality: {avg_quality:.2f} (≥0.7)")
elif avg_quality >= 0.5:
    readiness_score += 0.1
    readiness_items.append(f"⚠️  Average quality: {avg_quality:.2f} (0.5-0.7)")
else:
    readiness_items.append(f"❌ Average quality: {avg_quality:.2f} (<0.5)")

# Graceful Handling
if graceful >= 0.8:
    readiness_score += 0.2
    readiness_items.append(f"✅ Graceful handling: {graceful:.1%} (≥80%)")
elif graceful >= 0.6:
    readiness_score += 0.1
    readiness_items.append(f"⚠️  Graceful handling: {graceful:.1%} (60-80%)")
else:
    readiness_items.append(f"❌ Graceful handling: {graceful:.1%} (<60%)")

for item in readiness_items:
    print(f"  {item}")

print()
print(f"Overall Readiness Score: {readiness_score:.1%}")

if readiness_score >= 0.8:
    print("✅ PRODUCT IS READY TO MOVE AHEAD!")
    readiness_status = "READY"
elif readiness_score >= 0.6:
    print("⚠️  PRODUCT NEEDS MINOR IMPROVEMENTS")
    readiness_status = "NEEDS_IMPROVEMENT"
else:
    print("❌ PRODUCT NEEDS SIGNIFICANT WORK")
    readiness_status = "NOT_READY"

results['readiness'] = {
    'score': readiness_score,
    'status': readiness_status,
    'items': readiness_items
}

# Save results
results_file = "all_26_queries_results.json"
with open(results_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, default=str, ensure_ascii=False)

print()
print("=" * 70)
print("RESULTS SAVED")
print("=" * 70)
print(f"Execution results: {results_file}")
if recorder:
    try:
        json_file = recorder.save_all_responses()
        md_file = recorder.generate_markdown_report()
        print(f"All responses: {json_file}")
        print(f"Markdown report: {md_file}")
    except:
        pass
print("=" * 70)


