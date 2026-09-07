"""
Verify that responses are specific to the uploaded codebase
Compares LLM responses with actual codebase content
"""

import json
import re
from pathlib import Path

def verify_codebase_specificity():
    """Verify responses match actual codebase"""
    
    print("=" * 80)
    print("CODEBASE SPECIFICITY VERIFICATION")
    print("=" * 80)
    print()
    
    # Load test results
    results_file = Path(__file__).parent / "complete_stack_test_results.json"
    if not results_file.exists():
        print("❌ Results file not found")
        return
    
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    # Load actual codebase
    codebase_file = Path(__file__).parent / "test_codebases" / "comprehensive_vulnerabilities" / "app.py"
    if not codebase_file.exists():
        print("❌ Codebase file not found")
        return
    
    with open(codebase_file, 'r', encoding='utf-8') as f:
        actual_code = f.read()
    
    print("VERIFICATION RESULTS")
    print("-" * 80)
    print()
    
    tests = results.get('tests', [])
    specificity_scores = []
    
    for test in tests:
        if not test.get('success'):
            continue
        
        query_id = test.get('query_id')
        response = test.get('response', '')
        
        print(f"[{query_id}] {test.get('query', '')[:60]}...")
        
        # Check for file path references
        file_paths = re.findall(r'\b\w+\.py\b', response)
        has_file_path = len(file_paths) > 0
        
        # Check for line number references
        line_numbers = re.findall(r'line[s]?\s+\d+|:\d+|\d+:\d+', response, re.IGNORECASE)
        has_line_numbers = len(line_numbers) > 0
        
        # Check for actual code snippets
        code_blocks = re.findall(r'```python\s*(.*?)```', response, re.DOTALL)
        has_code = len(code_blocks) > 0
        
        # Verify code snippets match actual codebase
        code_matches = 0
        for code_block in code_blocks:
            # Extract key lines from code block
            lines = code_block.split('\n')
            for line in lines[:5]:  # Check first 5 lines
                if line.strip() and line.strip() in actual_code:
                    code_matches += 1
                    break
        
        # Calculate specificity score
        specificity = 0
        if has_file_path:
            specificity += 0.3
            print(f"  ✅ File paths referenced: {file_paths}")
        else:
            print(f"  ❌ No file paths referenced")
        
        if has_line_numbers:
            specificity += 0.3
            print(f"  ✅ Line numbers referenced: {line_numbers[:3]}")
        else:
            print(f"  ❌ No line numbers referenced")
        
        if has_code:
            specificity += 0.2
            print(f"  ✅ Code snippets included: {len(code_blocks)} blocks")
        else:
            print(f"  ❌ No code snippets included")
        
        if code_matches > 0:
            specificity += 0.2
            print(f"  ✅ Code matches actual codebase: {code_matches} matches")
        else:
            print(f"  ❌ Code does not match actual codebase")
        
        specificity_scores.append(specificity)
        print(f"  Specificity Score: {specificity*100:.0f}%")
        print()
    
    # Overall assessment
    avg_specificity = sum(specificity_scores) / len(specificity_scores) if specificity_scores else 0
    
    print("=" * 80)
    print("OVERALL ASSESSMENT")
    print("=" * 80)
    print()
    print(f"Average Specificity Score: {avg_specificity*100:.0f}%")
    print()
    
    if avg_specificity >= 0.8:
        print("✅ EXCELLENT - Responses are highly specific to codebase")
    elif avg_specificity >= 0.6:
        print("⚠️  GOOD - Responses are mostly specific")
    else:
        print("❌ POOR - Responses are not specific enough")
    
    print()
    print("=" * 80)

if __name__ == "__main__":
    verify_codebase_specificity()




