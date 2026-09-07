"""
Extract actual code examples from test responses
"""

import json
import re
from pathlib import Path
from typing import List, Dict

def extract_code_blocks(response: str) -> List[Dict[str, str]]:
    """Extract all code blocks from response"""
    code_blocks = []
    
    # Pattern for code blocks: ```language\ncode\n```
    pattern = r'```(\w+)?\n(.*?)```'
    matches = re.finditer(pattern, response, re.DOTALL)
    
    for match in matches:
        language = match.group(1) or 'python'
        code = match.group(2).strip()
        if len(code) > 20:  # Only substantial code blocks
            code_blocks.append({
                'language': language,
                'code': code,
                'length': len(code)
            })
    
    return code_blocks

def extract_wrapper_classes(response: str) -> List[str]:
    """Extract wrapper class definitions"""
    classes = []
    pattern = r'class\s+(\w*[Ww]rapper\w*|OldLibrary\w*|Legacy\w*|Security\w*|Safe\w*)[^:]*:'
    matches = re.findall(pattern, response)
    return list(set(matches))

def extract_wrapper_functions(response: str) -> List[str]:
    """Extract wrapper function definitions"""
    functions = []
    pattern = r'def\s+(\w*[Ww]rapper\w*|safe_\w*|secure_\w*|validate_\w*)\([^)]*\):'
    matches = re.findall(pattern, response)
    return list(set(matches))

def analyze_all_responses():
    """Extract code examples from all test responses"""
    results_file = Path(__file__).parent / "intensive_test_results.json"
    
    with open(results_file, 'r', encoding='utf-8') as f:
        results = json.load(f)
    
    all_code_examples = []
    wrapper_classes = set()
    wrapper_functions = set()
    
    for i, test in enumerate(results.get("tests", []), 1):
        category = test.get("category", "")
        query = test.get("query", "")
        response = test.get("response", "")
        
        code_blocks = extract_code_blocks(response)
        classes = extract_wrapper_classes(response)
        functions = extract_wrapper_functions(response)
        
        wrapper_classes.update(classes)
        wrapper_functions.update(functions)
        
        if code_blocks:
            all_code_examples.append({
                'test_number': i,
                'category': category,
                'query': query[:80],
                'code_blocks': code_blocks,
                'wrapper_classes': classes,
                'wrapper_functions': functions
            })
    
    return {
        'all_examples': all_code_examples,
        'unique_wrapper_classes': sorted(list(wrapper_classes)),
        'unique_wrapper_functions': sorted(list(wrapper_functions)),
        'total_code_blocks': sum(len(ex['code_blocks']) for ex in all_code_examples)
    }

def generate_code_examples_report(analysis: Dict) -> str:
    """Generate report with extracted code examples"""
    report = []
    report.append("# Extracted Code Examples from Test Responses\n\n")
    report.append("=" * 80 + "\n\n")
    
    report.append("## Summary\n\n")
    report.append(f"- **Total Code Blocks Extracted**: {analysis['total_code_blocks']}\n")
    report.append(f"- **Unique Wrapper Classes**: {len(analysis['unique_wrapper_classes'])}\n")
    report.append(f"- **Unique Wrapper Functions**: {len(analysis['unique_wrapper_functions'])}\n\n")
    
    report.append("## Wrapper Classes Identified\n\n")
    for cls in analysis['unique_wrapper_classes']:
        report.append(f"- `{cls}`\n")
    report.append("\n")
    
    report.append("## Wrapper Functions Identified\n\n")
    for func in analysis['unique_wrapper_functions']:
        report.append(f"- `{func}()`\n")
    report.append("\n")
    
    report.append("## Code Examples by Test\n\n")
    
    for example in analysis['all_examples']:
        report.append(f"### Test {example['test_number']}: {example['category'].upper()}\n\n")
        report.append(f"**Query**: {example['query']}\n\n")
        
        if example['wrapper_classes']:
            report.append(f"**Wrapper Classes**: {', '.join(example['wrapper_classes'])}\n\n")
        
        if example['wrapper_functions']:
            report.append(f"**Wrapper Functions**: {', '.join(example['wrapper_functions'])}\n\n")
        
        report.append(f"**Code Blocks Found**: {len(example['code_blocks'])}\n\n")
        
        # Show first substantial code block
        if example['code_blocks']:
            largest_block = max(example['code_blocks'], key=lambda x: x['length'])
            report.append(f"**Largest Code Block** ({largest_block['length']} chars):\n\n")
            report.append(f"```{largest_block['language']}\n{largest_block['code'][:500]}")
            if len(largest_block['code']) > 500:
                report.append("\n... [truncated] ...")
            report.append("\n```\n\n")
        
        report.append("---\n\n")
    
    return "".join(report)

if __name__ == "__main__":
    print("Extracting code examples from test responses...")
    analysis = analyze_all_responses()
    
    print(f"Found {analysis['total_code_blocks']} code blocks")
    print(f"Found {len(analysis['unique_wrapper_classes'])} unique wrapper classes")
    print(f"Found {len(analysis['unique_wrapper_functions'])} unique wrapper functions")
    
    print("\nGenerating report...")
    report = generate_code_examples_report(analysis)
    
    report_file = Path(__file__).parent / "EXTRACTED_CODE_EXAMPLES.md"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f"\n[OK] Code examples extracted!")
    print(f"Report saved to: {report_file}")
