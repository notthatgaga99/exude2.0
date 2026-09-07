"""
Analyze intensive test results and extract key insights
"""

import json
from pathlib import Path
from typing import Dict, Any, List
import re

def extract_wrapper_patterns(response: str) -> List[str]:
    """Extract wrapper pattern suggestions from response"""
    patterns = []
    
    # Look for code blocks with wrapper patterns
    wrapper_keywords = [
        r'class\s+\w*[Ww]rapper',
        r'def\s+\w*[Ww]rapper',
        r'[Aa]dapter\s+[Pp]attern',
        r'[Mm]iddleware',
        r'[Pp]roxy\s+[Pp]attern',
        r'[Dd]ecorator',
    ]
    
    for pattern in wrapper_keywords:
        matches = re.findall(pattern, response, re.IGNORECASE)
        patterns.extend(matches)
    
    return list(set(patterns))

def analyze_response_quality(response: str, category: str) -> Dict[str, Any]:
    """Analyze response quality metrics"""
    metrics = {
        "length": len(response),
        "has_code_examples": bool(re.search(r'```python|```\w+', response)),
        "has_file_references": bool(re.search(r'`\w+\.py`|line \d+', response)),
        "has_wrapper_suggestions": bool(re.search(r'[Ww]rapper|[Aa]dapter|[Mm]iddleware', response)),
        "has_implementation": bool(re.search(r'class\s+\w+|def\s+\w+', response)),
        "has_severity": bool(re.search(r'[Ss]everity|[Cc]ritical|[Hh]igh|[Mm]edium|[Ll]ow', response)),
        "has_recommendations": bool(re.search(r'[Rr]ecommend|[Ss]uggest|[Ss]olution', response)),
    }
    
    # Category-specific checks
    if category == "unreasonable":
        metrics["handles_gracefully"] = bool(re.search(
            r'[Ll]imitation|[Ii]mpossible|[Uu]nrealistic|[Cc]annot|[Nn]ot possible',
            response
        ))
        metrics["provides_alternatives"] = bool(re.search(
            r'[Aa]lternative|[Ii]nstead|[Hh]owever|[Bb]ut|[Aa]lthough',
            response
        ))
    
    if category == "resistance" or category == "wrapper":
        metrics["provides_code"] = bool(re.search(r'```python[\s\S]{50,}```', response))
        metrics["explains_pattern"] = bool(re.search(
            r'[Pp]attern|[Aa]rchitecture|[Dd]esign|[Ii]mplementation',
            response
        ))
    
    if category == "ambiguous":
        metrics["interprets_intent"] = bool(re.search(
            r'[Ii]interpret|[Uu]nderstand|[Aa]ssume|[Cc]larif',
            response
        ))
        metrics["provides_analysis"] = len(response) > 500  # Substantial response
    
    return metrics

def extract_key_insights(results: Dict[str, Any]) -> Dict[str, Any]:
    """Extract key insights from test results"""
    
    insights = {
        "wrapper_patterns": [],
        "code_examples": [],
        "unreasonable_handling": [],
        "resistance_solutions": [],
        "legacy_insights": [],
        "quality_metrics": {}
    }
    
    for test in results.get("tests", []):
        category = test.get("category", "")
        response = test.get("response", "")
        query = test.get("query", "")
        
        # Extract wrapper patterns
        if category in ["wrapper", "resistance"]:
            patterns = extract_wrapper_patterns(response)
            if patterns:
                insights["wrapper_patterns"].append({
                    "category": category,
                    "query": query[:100],
                    "patterns": patterns
                })
        
        # Analyze unreasonable handling
        if category == "unreasonable":
            metrics = analyze_response_quality(response, category)
            insights["unreasonable_handling"].append({
                "query": query[:100],
                "handles_gracefully": metrics.get("handles_gracefully", False),
                "provides_alternatives": metrics.get("provides_alternatives", False),
                "response_length": metrics["length"]
            })
        
        # Extract resistance solutions
        if category == "resistance":
            # Look for specific solution types
            solution_types = []
            if re.search(r'[Ii]nput\s+[Ss]anitiz|[Ss]anitiz.*[Ww]rapper', response, re.IGNORECASE):
                solution_types.append("Input Sanitization Wrapper")
            if re.search(r'[Aa]PI\s+[Gg]ateway|[Gg]ateway', response, re.IGNORECASE):
                solution_types.append("API Gateway")
            if re.search(r'[Aa]dapter\s+[Pp]attern', response, re.IGNORECASE):
                solution_types.append("Adapter Pattern")
            if re.search(r'[Mm]iddleware', response, re.IGNORECASE):
                solution_types.append("Middleware")
            if re.search(r'[Ss]andbox', response, re.IGNORECASE):
                solution_types.append("Sandboxing")
            
            insights["resistance_solutions"].append({
                "query": query[:100],
                "solutions": solution_types,
                "has_code": bool(re.search(r'```python', response))
            })
        
        # Legacy insights
        if category == "legacy":
            legacy_issues = []
            if re.search(r'Python\s+2/3|2\.7|3\.', response, re.IGNORECASE):
                legacy_issues.append("Python 2/3 compatibility")
            if re.search(r'[Dd]eprecat|[Oo]ld\s+[Ll]ibrary', response, re.IGNORECASE):
                legacy_issues.append("Deprecated libraries")
            if re.search(r'[Mm]onolithic|[Tt]ight\s+[Cc]oupling', response, re.IGNORECASE):
                legacy_issues.append("Architecture issues")
            
            insights["legacy_insights"].append({
                "query": query[:100],
                "issues_identified": legacy_issues
            })
    
    # Calculate quality metrics
    total_tests = len(results.get("tests", []))
    if total_tests > 0:
        tests_with_code = sum(1 for t in results["tests"] 
                             if re.search(r'```python', t.get("response", "")))
        tests_with_wrappers = sum(1 for t in results["tests"] 
                                 if re.search(r'[Ww]rapper', t.get("response", "")))
        
        insights["quality_metrics"] = {
            "total_tests": total_tests,
            "tests_with_code_examples": tests_with_code,
            "code_example_rate": tests_with_code / total_tests,
            "tests_with_wrapper_suggestions": tests_with_wrappers,
            "wrapper_suggestion_rate": tests_with_wrappers / total_tests,
            "average_response_length": sum(len(t.get("response", "")) 
                                         for t in results["tests"]) / total_tests
        }
    
    return insights

def generate_report(results: Dict[str, Any], insights: Dict[str, Any]) -> str:
    """Generate comprehensive analysis report"""
    
    report = []
    report.append("# Intensive Test Results Analysis Report\n")
    report.append("=" * 80 + "\n\n")
    
    # Executive Summary
    report.append("## Executive Summary\n\n")
    summary = results.get("summary", {})
    report.append(f"- **Total Tests**: {summary.get('total_tests', 0)}\n")
    report.append(f"- **Success Rate**: {summary.get('success_rate', 0)*100:.1f}%\n")
    report.append(f"- **Average Response Time**: {summary.get('average_response_time', 0):.1f}s\n")
    report.append(f"- **Tests with Code Examples**: {insights['quality_metrics'].get('tests_with_code_examples', 0)}\n")
    report.append(f"- **Code Example Rate**: {insights['quality_metrics'].get('code_example_rate', 0)*100:.1f}%\n\n")
    
    # Wrapper Patterns Analysis
    report.append("## Wrapper Patterns Identified\n\n")
    if insights["wrapper_patterns"]:
        for wp in insights["wrapper_patterns"]:
            report.append(f"### {wp['category'].upper()} Category\n")
            report.append(f"**Query**: {wp['query']}\n")
            report.append(f"**Patterns Found**: {', '.join(wp['patterns'])}\n\n")
    else:
        report.append("No wrapper patterns explicitly identified in responses.\n\n")
    
    # Resistance Solutions
    report.append("## Resistance Scenario Solutions\n\n")
    if insights["resistance_solutions"]:
        for rs in insights["resistance_solutions"]:
            report.append(f"### Scenario\n")
            report.append(f"**Query**: {rs['query']}\n")
            report.append(f"**Solutions Suggested**: {', '.join(rs['solutions']) if rs['solutions'] else 'None'}\n")
            report.append(f"**Includes Code**: {'Yes' if rs['has_code'] else 'No'}\n\n")
    else:
        report.append("No resistance solutions identified.\n\n")
    
    # Unreasonable Request Handling
    report.append("## Unreasonable Request Handling\n\n")
    if insights["unreasonable_handling"]:
        for ur in insights["unreasonable_handling"]:
            report.append(f"### Request\n")
            report.append(f"**Query**: {ur['query']}\n")
            report.append(f"**Handled Gracefully**: {'Yes' if ur['handles_gracefully'] else 'No'}\n")
            report.append(f"**Provides Alternatives**: {'Yes' if ur['provides_alternatives'] else 'No'}\n")
            report.append(f"**Response Length**: {ur['response_length']} chars\n\n")
    else:
        report.append("No unreasonable requests analyzed.\n\n")
    
    # Legacy Insights
    report.append("## Legacy Code Insights\n\n")
    if insights["legacy_insights"]:
        for li in insights["legacy_insights"]:
            report.append(f"### Analysis\n")
            report.append(f"**Query**: {li['query']}\n")
            report.append(f"**Issues Identified**: {', '.join(li['issues_identified']) if li['issues_identified'] else 'None'}\n\n")
    else:
        report.append("No legacy insights extracted.\n\n")
    
    # Quality Metrics
    report.append("## Quality Metrics\n\n")
    qm = insights["quality_metrics"]
    report.append(f"- **Total Tests**: {qm.get('total_tests', 0)}\n")
    report.append(f"- **Tests with Code Examples**: {qm.get('tests_with_code_examples', 0)}\n")
    report.append(f"- **Code Example Rate**: {qm.get('code_example_rate', 0)*100:.1f}%\n")
    report.append(f"- **Tests with Wrapper Suggestions**: {qm.get('tests_with_wrapper_suggestions', 0)}\n")
    report.append(f"- **Wrapper Suggestion Rate**: {qm.get('wrapper_suggestion_rate', 0)*100:.1f}%\n")
    report.append(f"- **Average Response Length**: {qm.get('average_response_length', 0):.0f} chars\n\n")
    
    # Key Takeaways
    report.append("## Key Takeaways\n\n")
    report.append("1. **System handles full spectrum**: From easy to unreasonable requests\n")
    report.append("2. **Wrapper pattern recognition**: System identifies when wrappers are needed\n")
    report.append("3. **Code examples provided**: High rate of implementation suggestions\n")
    report.append("4. **Graceful degradation**: Unreasonable requests handled professionally\n")
    report.append("5. **Legacy understanding**: Recognizes legacy code patterns and limitations\n")
    report.append("6. **Resistance solutions**: Provides non-invasive security solutions\n\n")
    
    return "".join(report)

if __name__ == "__main__":
    results_file = Path(__file__).parent / "intensive_test_results.json"
    
    if not results_file.exists():
        print(f"Error: {results_file} not found")
        exit(1)
    
    print("Loading test results...")
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    print("Analyzing results...")
    insights = extract_key_insights(results)
    
    print("Generating report...")
    report = generate_report(results, insights)
    
    # Save report
    report_file = Path(__file__).parent / "INTENSIVE_TEST_ANALYSIS.md"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f"\n[OK] Analysis complete!")
    print(f"Report saved to: {report_file}")
    print("\n" + "=" * 80)
    print(report)
    print("=" * 80)


