"""
Analyze Efficiency Metrics from Test Results
"""

import json
from pathlib import Path
from typing import Dict, Any, List

def analyze_efficiency(results_file: Path) -> Dict[str, Any]:
    """Analyze efficiency metrics from test results"""
    
    if not results_file.exists():
        return {"error": f"Results file not found: {results_file}"}
    
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    analysis = {
        'file': str(results_file),
        'timestamp': results.get('start_time', 'unknown'),
        'efficiency_metrics': {},
        'performance_metrics': {},
        'quality_metrics': {},
        'recommendations': []
    }
    
    # Get test data
    tests = results.get('tests', [])
    summary = results.get('summary', {})
    components = results.get('components', {})
    
    if not tests:
        return {"error": "No test data found"}
    
    # Calculate efficiency metrics
    successful_tests = [t for t in tests if t.get('success', False)]
    total_tests = len(tests)
    
    # Response time efficiency
    response_times = [t.get('response_time', 0) for t in successful_tests]
    avg_time = sum(response_times) / len(response_times) if response_times else 0
    min_time = min(response_times) if response_times else 0
    max_time = max(response_times) if response_times else 0
    
    # Token efficiency (if available)
    response_lengths = [t.get('response_length', 0) for t in successful_tests]
    avg_length = sum(response_lengths) / len(response_lengths) if response_lengths else 0
    
    # Context efficiency
    context_retrieved = sum(1 for t in tests if t.get('context_retrieved', False))
    context_rate = context_retrieved / total_tests if total_tests > 0 else 0
    
    # Cache efficiency
    cache_hits = sum(1 for t in tests if t.get('used_cache', False))
    cache_rate = cache_hits / total_tests if total_tests > 0 else 0
    
    # Quality efficiency
    quality_scores = [t.get('quality_score', 0) for t in successful_tests if t.get('quality_score')]
    avg_quality = sum(quality_scores) / len(quality_scores) if quality_scores else 0
    
    # Build efficiency metrics
    analysis['efficiency_metrics'] = {
        'response_time': {
            'average': avg_time,
            'min': min_time,
            'max': max_time,
            'target': 60,  # 60 seconds target
            'efficiency_score': max(0, 1 - (avg_time / 60)) if avg_time > 0 else 0  # 0-1 scale
        },
        'token_usage': {
            'avg_response_length': avg_length,
            'context_retrieved_rate': context_rate,
            'cache_hit_rate': cache_rate
        },
        'quality': {
            'average_score': avg_quality,
            'target': 0.7,
            'efficiency_score': avg_quality if avg_quality > 0 else 0
        }
    }
    
    # Performance metrics
    analysis['performance_metrics'] = {
        'success_rate': summary.get('success_rate', 0),
        'total_tests': total_tests,
        'successful': len(successful_tests),
        'failed': total_tests - len(successful_tests),
        'timeouts': sum(1 for t in tests if t.get('timeout', False)),
        'avg_response_time': avg_time,
        'max_response_time': max_time
    }
    
    # Quality metrics
    if quality_scores:
        quality_metrics = {}
        for test in successful_tests:
            qm = test.get('quality_metrics', {})
            for key, value in qm.items():
                if key not in quality_metrics:
                    quality_metrics[key] = {'count': 0, 'total': 0}
                if value:
                    quality_metrics[key]['count'] += 1
                quality_metrics[key]['total'] += 1
        
        analysis['quality_metrics'] = {
            k: v['count'] / v['total'] if v['total'] > 0 else 0
            for k, v in quality_metrics.items()
        }
        analysis['quality_metrics']['average_score'] = avg_quality
    
    # Generate recommendations
    recommendations = []
    
    # Response time recommendations
    if avg_time > 60:
        recommendations.append({
            'category': 'response_time',
            'priority': 'high',
            'issue': f'Average response time ({avg_time:.1f}s) exceeds target (60s)',
            'suggestion': 'Consider: reducing max_tokens, optimizing prompts, using caching, or parallel processing'
        })
    elif avg_time > 30:
        recommendations.append({
            'category': 'response_time',
            'priority': 'medium',
            'issue': f'Average response time ({avg_time:.1f}s) is acceptable but could be improved',
            'suggestion': 'Consider: adaptive token limits, smarter context selection, or response caching'
        })
    else:
        recommendations.append({
            'category': 'response_time',
            'priority': 'low',
            'issue': f'Average response time ({avg_time:.1f}s) is excellent',
            'suggestion': 'Maintain current optimizations'
        })
    
    # Quality recommendations
    if avg_quality > 0:
        if avg_quality < 0.7:
            recommendations.append({
                'category': 'quality',
                'priority': 'high',
                'issue': f'Average quality score ({avg_quality:.2f}) below threshold (0.7)',
                'suggestion': 'Improve prompts, ensure codebase context is loaded, validate responses'
            })
        elif avg_quality < 0.8:
            recommendations.append({
                'category': 'quality',
                'priority': 'medium',
                'issue': f'Average quality score ({avg_quality:.2f}) is good but could be better',
                'suggestion': 'Enhance prompts for more specific responses, improve context selection'
            })
        else:
            recommendations.append({
                'category': 'quality',
                'priority': 'low',
                'issue': f'Average quality score ({avg_quality:.2f}) is excellent',
                'suggestion': 'Maintain current quality standards'
            })
    
    # Cache recommendations
    if cache_rate < 0.3:
        recommendations.append({
            'category': 'caching',
            'priority': 'medium',
            'issue': f'Cache hit rate ({cache_rate*100:.1f}%) is low',
            'suggestion': 'Increase cache TTL, implement query normalization, or pre-warm cache'
        })
    
    # Context recommendations
    if context_rate < 0.8:
        recommendations.append({
            'category': 'context',
            'priority': 'high',
            'issue': f'Context retrieval rate ({context_rate*100:.1f}%) is low',
            'suggestion': 'Ensure codebase path is correct, check file permissions, improve context loading logic'
        })
    
    analysis['recommendations'] = recommendations
    
    return analysis


def print_efficiency_report(analysis: Dict[str, Any]):
    """Print formatted efficiency report"""
    
    if 'error' in analysis:
        print(f"❌ Error: {analysis['error']}")
        return
    
    print("=" * 80)
    print("EFFICIENCY ANALYSIS REPORT")
    print("=" * 80)
    print()
    print(f"Results File: {analysis['file']}")
    print(f"Timestamp: {analysis['timestamp']}")
    print()
    
    # Performance Metrics
    perf = analysis['performance_metrics']
    print("PERFORMANCE METRICS")
    print("-" * 80)
    print(f"Success Rate: {perf['success_rate']*100:.1f}% ({perf['successful']}/{perf['total_tests']})")
    print(f"Failed: {perf['failed']}")
    print(f"Timeouts: {perf['timeouts']}")
    print()
    
    # Efficiency Metrics
    eff = analysis['efficiency_metrics']
    print("EFFICIENCY METRICS")
    print("-" * 80)
    
    # Response Time
    rt = eff['response_time']
    print(f"Response Time:")
    print(f"  Average: {rt['average']:.1f}s")
    print(f"  Min: {rt['min']:.1f}s")
    print(f"  Max: {rt['max']:.1f}s")
    print(f"  Target: {rt['target']}s")
    print(f"  Efficiency Score: {rt['efficiency_score']*100:.1f}%")
    
    if rt['average'] <= rt['target']:
        print(f"  Status: ✅ Within target")
    else:
        print(f"  Status: ⚠️  Exceeds target by {rt['average'] - rt['target']:.1f}s")
    print()
    
    # Token Usage
    tu = eff['token_usage']
    print(f"Token Usage:")
    print(f"  Average Response Length: {tu['avg_response_length']:.0f} chars")
    print(f"  Context Retrieved Rate: {tu['context_retrieved_rate']*100:.1f}%")
    print(f"  Cache Hit Rate: {tu['cache_hit_rate']*100:.1f}%")
    print()
    
    # Quality
    q = eff['quality']
    print(f"Quality:")
    print(f"  Average Score: {q['average_score']:.2f}")
    print(f"  Target: {q['target']}")
    print(f"  Efficiency Score: {q['efficiency_score']*100:.1f}%")
    
    if q['average_score'] >= q['target']:
        print(f"  Status: ✅ Meets quality threshold")
    else:
        print(f"  Status: ⚠️  Below quality threshold")
    print()
    
    # Quality Metrics (if available)
    if analysis.get('quality_metrics'):
        qm = analysis['quality_metrics']
        print("QUALITY BREAKDOWN")
        print("-" * 80)
        for metric, value in qm.items():
            if metric != 'average_score':
                print(f"  {metric.replace('_', ' ').title()}: {value*100:.1f}%")
        print()
    
    # Recommendations
    print("RECOMMENDATIONS")
    print("-" * 80)
    
    high_priority = [r for r in analysis['recommendations'] if r['priority'] == 'high']
    medium_priority = [r for r in analysis['recommendations'] if r['priority'] == 'medium']
    low_priority = [r for r in analysis['recommendations'] if r['priority'] == 'low']
    
    if high_priority:
        print("🔴 HIGH PRIORITY:")
        for rec in high_priority:
            print(f"  • {rec['category'].upper()}: {rec['issue']}")
            print(f"    → {rec['suggestion']}")
        print()
    
    if medium_priority:
        print("🟡 MEDIUM PRIORITY:")
        for rec in medium_priority:
            print(f"  • {rec['category'].upper()}: {rec['issue']}")
            print(f"    → {rec['suggestion']}")
        print()
    
    if low_priority:
        print("🟢 LOW PRIORITY:")
        for rec in low_priority:
            print(f"  • {rec['category'].upper()}: {rec['issue']}")
            print(f"    → {rec['suggestion']}")
        print()
    
    # Overall Efficiency Score
    print("OVERALL EFFICIENCY SCORE")
    print("-" * 80)
    
    # Calculate overall score (weighted average)
    time_efficiency = rt['efficiency_score']
    quality_efficiency = q['efficiency_score']
    cache_efficiency = tu['cache_hit_rate']
    context_efficiency = tu['context_retrieved_rate']
    
    overall_score = (
        time_efficiency * 0.4 +  # 40% weight on speed
        quality_efficiency * 0.4 +  # 40% weight on quality
        cache_efficiency * 0.1 +  # 10% weight on caching
        context_efficiency * 0.1  # 10% weight on context
    )
    
    print(f"Overall Efficiency: {overall_score*100:.1f}%")
    print()
    
    if overall_score >= 0.8:
        print("✅ EXCELLENT EFFICIENCY")
    elif overall_score >= 0.6:
        print("⚠️  GOOD EFFICIENCY - Room for improvement")
    else:
        print("❌ EFFICIENCY NEEDS IMPROVEMENT")
    
    print()
    print("=" * 80)


# Main execution
if __name__ == "__main__":
    training_dir = Path(__file__).parent
    
    # Check for different result files
    result_files = [
        training_dir / "high_performance_test_results.json",
        training_dir / "optimized_stack_test_results.json",
        training_dir / "complete_stack_test_results.json"
    ]
    
    print("=" * 80)
    print("EFFICIENCY ANALYSIS")
    print("=" * 80)
    print()
    
    found_files = [f for f in result_files if f.exists()]
    
    if not found_files:
        print("❌ No results files found. Please run a test first:")
        print("   - test_high_performance_stack.py")
        print("   - test_optimized_stack.py")
        print("   - test_complete_stack_simple.py")
        sys.exit(1)
    
    # Analyze all found files
    for result_file in found_files:
        print()
        analysis = analyze_efficiency(result_file)
        print_efficiency_report(analysis)
        print()




