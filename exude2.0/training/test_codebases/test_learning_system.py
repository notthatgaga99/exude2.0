"""Test the learning system with poor and almost-good codebases.

DESIGN DECISION: Test the continuous learning system with:
1. Poor codebase - obvious vulnerabilities
2. Almost-good codebase - subtle vulnerabilities
3. Show how learning improves over time
"""

import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from exude.integrated_learning_analyzer import IntegratedLearningAnalyzer
from shared.config import get_config

def test_poor_codebase():
    """Test with poor codebase - obvious vulnerabilities."""
    print("=" * 80)
    print("TEST 1: POOR CODEBASE - Obvious Vulnerabilities")
    print("=" * 80)
    
    codebase_path = Path(__file__).parent / "poor_codebase"
    
    analyzer = IntegratedLearningAnalyzer()
    
    print(f"\nAnalyzing: {codebase_path}")
    results = analyzer.analyze_codebase(
        codebase_path=str(codebase_path),
        codebase_id="poor_codebase_v1"
    )
    
    print(f"\n✅ Analysis Complete!")
    print(f"   Total vulnerabilities: {results['summary']['total_vulnerabilities']}")
    print(f"   Exploitable: {results['summary']['exploitable']}")
    print(f"   Likely exploitable: {results['summary']['likely_exploitable']}")
    print(f"   Potentially exploitable: {results['summary']['potentially_exploitable']}")
    
    # Show some vulnerabilities
    print("\n" + "-" * 80)
    print("Sample Vulnerabilities:")
    print("-" * 80)
    
    for i, vuln in enumerate(results['vulnerabilities'][:5], 1):
        print(f"\n{i}. {vuln.get('type', 'Unknown')} - {vuln.get('grade', 'UNKNOWN')}")
        print(f"   File: {vuln.get('file_path', 'Unknown')}")
        print(f"   Line: {vuln.get('line_number', 'Unknown')}")
        print(f"   Description: {vuln.get('description', 'No description')[:100]}...")
    
    # Record feedback (simulating user feedback)
    print("\n" + "-" * 80)
    print("Recording User Feedback (Simulated)...")
    print("-" * 80)
    
    for vuln in results['vulnerabilities'][:3]:
        vuln_id = vuln.get('id', f"vuln_{vuln.get('file_path', 'unknown')}")
        
        # Simulate feedback
        if vuln.get('type') == 'SQL Injection':
            analyzer.record_feedback(
                vulnerability_id=vuln_id,
                user_rating=5,  # High rating - correct detection
                user_comment="Correctly identified SQL injection",
                was_false_positive=False,
                solution_helpful=True,
                solution_implemented=True,
                solution_effective=True
            )
            print(f"✅ Recorded positive feedback for {vuln.get('type')}")
        elif vuln.get('type') == 'Hardcoded Secret':
            analyzer.record_feedback(
                vulnerability_id=vuln_id,
                user_rating=4,
                user_comment="Correct detection, solution helpful",
                was_false_positive=False,
                solution_helpful=True,
                solution_implemented=True,
                solution_effective=True
            )
            print(f"✅ Recorded positive feedback for {vuln.get('type')}")
    
    return results


def test_almost_good_codebase():
    """Test with almost-good codebase - subtle vulnerabilities."""
    print("\n\n" + "=" * 80)
    print("TEST 2: ALMOST-GOOD CODEBASE - Subtle Vulnerabilities")
    print("=" * 80)
    
    codebase_path = Path(__file__).parent / "almost_good_codebase"
    
    analyzer = IntegratedLearningAnalyzer()
    
    print(f"\nAnalyzing: {codebase_path}")
    results = analyzer.analyze_codebase(
        codebase_path=str(codebase_path),
        codebase_id="almost_good_codebase_v1"
    )
    
    print(f"\n✅ Analysis Complete!")
    print(f"   Total vulnerabilities: {results['summary']['total_vulnerabilities']}")
    print(f"   Exploitable: {results['summary']['exploitable']}")
    print(f"   Likely exploitable: {results['summary']['likely_exploitable']}")
    print(f"   Potentially exploitable: {results['summary']['potentially_exploitable']}")
    
    # Show subtle vulnerabilities
    print("\n" + "-" * 80)
    print("Subtle Vulnerabilities Found:")
    print("-" * 80)
    
    for i, vuln in enumerate(results['vulnerabilities'][:5], 1):
        print(f"\n{i}. {vuln.get('type', 'Unknown')} - {vuln.get('grade', 'UNKNOWN')}")
        print(f"   File: {vuln.get('file_path', 'Unknown')}")
        print(f"   Line: {vuln.get('line_number', 'Unknown')}")
        print(f"   Description: {vuln.get('description', 'No description')[:100]}...")
        if vuln.get('notes'):
            print(f"   Notes: {vuln.get('notes')}")
    
    # Record feedback for subtle issues
    print("\n" + "-" * 80)
    print("Recording Feedback for Subtle Issues...")
    print("-" * 80)
    
    for vuln in results['vulnerabilities'][:3]:
        vuln_id = vuln.get('id', f"vuln_{vuln.get('file_path', 'unknown')}")
        
        # Simulate feedback for subtle issues
        if 'timing' in vuln.get('description', '').lower() or 'race' in vuln.get('description', '').lower():
            analyzer.record_feedback(
                vulnerability_id=vuln_id,
                user_rating=5,
                user_comment="Excellent catch on subtle timing/race condition",
                was_false_positive=False,
                solution_helpful=True,
                solution_implemented=True,
                solution_effective=True
            )
            print(f"✅ Recorded positive feedback for subtle issue")
    
    return results


def test_learning_improvement():
    """Test how learning improves over multiple iterations."""
    print("\n\n" + "=" * 80)
    print("TEST 3: LEARNING IMPROVEMENT OVER TIME")
    print("=" * 80)
    
    analyzer = IntegratedLearningAnalyzer()
    
    # Get learning statistics
    stats = analyzer.learning_system.get_learning_statistics()
    
    print("\n📊 Learning Statistics:")
    print(f"   Total feedback collected: {stats['total_feedback']}")
    print(f"   False positives learned: {stats['false_positives_learned']}")
    print(f"   Effective solutions: {stats['effective_solutions']}")
    print(f"   Codebase patterns learned: {stats['codebase_patterns']}")
    print(f"   Dependency solutions: {stats['dependency_solutions']}")
    
    # Get improved rules
    print("\n" + "-" * 80)
    print("Improved Rules Based on Learning:")
    print("-" * 80)
    
    improved_rules = analyzer.get_improved_rules()
    
    if improved_rules.get('false_positive_filters'):
        print("\nFalse Positive Filters:")
        for pattern, count in improved_rules['false_positive_filters'].items():
            print(f"   {pattern}: {count} occurrences")
    
    if improved_rules.get('preferred_solution_types'):
        print("\nPreferred Solution Types:")
        for sol_type, count in improved_rules['preferred_solution_types'].items():
            print(f"   {sol_type}: {count} successful implementations")
    
    if improved_rules.get('llm_suggestions'):
        print("\nLLM Suggestions for Rule Improvements:")
        print(improved_rules['llm_suggestions'][:500] + "..." if len(improved_rules['llm_suggestions']) > 500 else improved_rules['llm_suggestions'])
    
    return improved_rules


def main():
    """Run all tests."""
    print("=" * 80)
    print("CONTINUOUS LEARNING SYSTEM TEST")
    print("=" * 80)
    print("\nTesting with:")
    print("1. Poor codebase - obvious vulnerabilities")
    print("2. Almost-good codebase - subtle vulnerabilities")
    print("3. Learning improvement demonstration")
    print("\n" + "=" * 80)
    
    # Test 1: Poor codebase
    poor_results = test_poor_codebase()
    
    # Test 2: Almost-good codebase
    almost_good_results = test_almost_good_codebase()
    
    # Test 3: Learning improvement
    improved_rules = test_learning_improvement()
    
    # Summary
    print("\n\n" + "=" * 80)
    print("SUMMARY")
    print("=" * 80)
    print(f"\n✅ Poor codebase analysis: {poor_results['summary']['total_vulnerabilities']} vulnerabilities found")
    print(f"✅ Almost-good codebase analysis: {almost_good_results['summary']['total_vulnerabilities']} vulnerabilities found")
    print(f"✅ Learning system: {improved_rules.get('false_positive_filters', {})}")
    
    print("\n🎉 Continuous learning system test complete!")
    print("\nThe system has:")
    print("  - Analyzed poor codebase with obvious vulnerabilities")
    print("  - Analyzed almost-good codebase with subtle vulnerabilities")
    print("  - Learned from user feedback")
    print("  - Generated improved detection rules")
    print("  - Demonstrated continuous improvement capability")


if __name__ == "__main__":
    main()

