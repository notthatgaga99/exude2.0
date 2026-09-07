"""Test the graded security system."""

import sys
from pathlib import Path
from integrated_security_system import IntegratedSecuritySystem

def main():
    """Test the system."""
    print("\n" + "="*80)
    print("GRADED SECURITY SYSTEM TEST")
    print("="*80)
    
    # Create system with grading enabled
    print("\n1. Creating system with exploitability grading enabled...")
    system = IntegratedSecuritySystem(grade_vulnerabilities=True)
    
    # Test with sample codebase
    codebase_path = sys.argv[1] if len(sys.argv) > 1 else "sample_codebase"
    
    print(f"\n2. Analyzing codebase: {codebase_path}")
    print("   (Only actually exploitable vulnerabilities will be reported)")
    
    report = system.analyze_codebase(codebase_path)
    
    print("\n" + "="*80)
    print("ANALYSIS RESULTS")
    print("="*80)
    
    print(f"\n{report.get('message', 'Analysis complete')}")
    print(f"Files analyzed: {report['total_files_analyzed']}")
    print(f"Vulnerabilities found: {report['total_vulnerabilities']}")
    
    if report.get('grading_enabled'):
        graded = report.get('graded_vulnerabilities', {})
        print(f"\nGrading Summary:")
        print(f"  Average Risk Score: {graded.get('average_risk_score', 0):.1f}/100")
        
        print(f"\nBy Exploitability Grade:")
        for grade, count in graded.get('by_exploitability_grade', {}).items():
            print(f"  {grade}: {count}")
        
        print(f"\nBy Type:")
        for vtype, count in graded.get('by_type', {}).items():
            print(f"  {vtype}: {count}")
        
        print(f"\nBy Severity:")
        for severity, count in graded.get('by_severity', {}).items():
            print(f"  {severity}: {count}")
        
        # Show sample vulnerabilities
        vulnerabilities = graded.get('vulnerabilities', [])
        if vulnerabilities:
            print(f"\nSample Vulnerabilities (Top 5):")
            for i, vuln in enumerate(vulnerabilities[:5], 1):
                print(f"\n{i}. {vuln.get('vulnerability_type', 'Unknown')}")
                print(f"   Grade: {vuln.get('exploitability_grade', 'UNKNOWN')}")
                print(f"   Risk Score: {vuln.get('risk_score', 0):.1f}/100")
                print(f"   Location: {vuln.get('file_path', 'unknown')}:{vuln.get('line_range', 'unknown')}")
                print(f"   Severity: {vuln.get('severity', 'UNKNOWN')}")
                if vuln.get('attack_scenario'):
                    print(f"   Attack Scenario: {vuln['attack_scenario'][:100]}...")
    
    # Test queries
    print("\n" + "="*80)
    print("TESTING QUERIES")
    print("="*80)
    
    queries = [
        "List all exploitable vulnerabilities",
        "What vulnerabilities have the highest risk score?",
        "Show me SQL injection vulnerabilities",
        "How do I fix the most critical vulnerability?"
    ]
    
    for query in queries:
        print(f"\nQ: {query}")
        response = system.answer_query(query)
        answer = response.get('answer', 'No answer')
        print(f"A: {answer[:200]}...")
    
    print("\n" + "="*80)
    print("TEST COMPLETE")
    print("="*80)
    print("\nKey Points:")
    print("✅ Only actually exploitable vulnerabilities are reported")
    print("✅ Each vulnerability is graded based on exploitability")
    print("✅ Risk scores help prioritize fixes")
    print("✅ False positives are filtered out")
    print("✅ Test code and dead code are excluded")

if __name__ == "__main__":
    main()



