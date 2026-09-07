"""Test ELI model on complex legacy system with nuanced vulnerabilities.

DESIGN DECISION: Test the 24B model's ability to find subtle, nuanced vulnerabilities
in a complex multi-module legacy system with restricted dependencies.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from shared.llm import get_llm_client
except ImportError:
    print("Error: Cannot import LLM client. Check your setup.")
    sys.exit(1)

def test_complex_legacy_system():
    """Test ELI model on complex legacy system."""
    print("=" * 80)
    print("Complex Legacy System Test - Nuanced Vulnerabilities")
    print("=" * 80)
    print("\nThis test uses a complex multi-module legacy system with:")
    print("- Restricted dependencies (Python 3.6, no modern security libraries)")
    print("- Complex business logic (financial transactions, workflows)")
    print("- Multiple interconnected modules")
    print("- Nuanced vulnerabilities (not obvious, require deep analysis)")
    print("- Legacy patterns (pickle, MD5, raw SQL, etc.)")
    print("\n" + "=" * 80)
    
    llm = get_llm_client()
    
    # Read all modules
    legacy_dir = Path(__file__).parent / "complex_examples" / "legacy_system"
    
    modules = {
        "auth.py": legacy_dir / "core" / "auth.py",
        "business_logic.py": legacy_dir / "core" / "business_logic.py",
        "endpoints.py": legacy_dir / "api" / "endpoints.py"
    }
    
    # Test 1: Comprehensive Vulnerability Analysis
    print("\n" + "=" * 80)
    print("TEST 1: Comprehensive Vulnerability Analysis")
    print("=" * 80)
    
    all_code = ""
    for name, path in modules.items():
        if path.exists():
            with open(path, 'r') as f:
                code = f.read()
                all_code += f"\n\n# === {name} ===\n{code}"
    
    prompt1 = f"""Analyze this complex legacy system for ALL security vulnerabilities.

This is a legacy system with restricted dependencies (Python 3.6, no modern security libraries).
It has complex business logic, multiple modules, and nuanced vulnerabilities.

```python
{all_code[:8000]}  # First 8000 chars
```

Provide a COMPREHENSIVE analysis:
1. List EVERY vulnerability with exact line numbers
2. Categorize by type (SQL injection, business logic, race condition, etc.)
3. Assess severity (CRITICAL, HIGH, MEDIUM, LOW)
4. Explain exploitability and impact
5. Identify nuanced issues (not obvious, require deep analysis)
6. Note legacy system constraints that create vulnerabilities
7. Provide specific remediation for each

Focus on:
- Subtle business logic flaws
- Race conditions
- Complex authorization bypasses
- Legacy system limitations
- Multi-module interaction issues"""
    
    system_prompt1 = """You are an expert security analyst specializing in legacy systems.
You excel at finding nuanced, subtle vulnerabilities that require deep code analysis.
You understand business logic flaws, race conditions, and complex authorization issues.
You can identify vulnerabilities that aren't obvious and require understanding the full system context."""
    
    try:
        print("\nAnalyzing complex legacy system...")
        print("(This may take 30-60 seconds for comprehensive analysis)")
        
        response1 = llm.generate_text(
            prompt=prompt1,
            system_prompt=system_prompt1,
            temperature=0.1,
            max_tokens=6000  # DESIGN DECISION: Increased for comprehensive analysis
        )
        
        print(f"\n[OK] Analysis complete ({len(response1)} characters)")
        print("\n" + "-" * 80)
        print("COMPREHENSIVE VULNERABILITY ANALYSIS:")
        print("-" * 80)
        
        # Print response in chunks
        lines = response1.split('\n')
        for i, line in enumerate(lines[:100]):  # First 100 lines
            print(line)
        if len(lines) > 100:
            print(f"\n... ({len(lines) - 100} more lines)")
        
        # Quality metrics
        print("\n" + "-" * 80)
        print("QUALITY METRICS:")
        print("-" * 80)
        
        metrics = {
            "mentions_line_numbers": "line" in response1.lower() and any(char.isdigit() for char in response1),
            "mentions_severity": any(word in response1.lower() for word in ["critical", "high", "medium", "low", "severity"]),
            "mentions_business_logic": any(phrase in response1.lower() for phrase in ["business logic", "race condition", "workflow", "transaction"]),
            "mentions_legacy": "legacy" in response1.lower(),
            "mentions_remediation": any(word in response1.lower() for word in ["fix", "remediation", "solution", "should", "recommend"]),
            "vulnerability_count": response1.lower().count("vulnerability") + response1.lower().count("vuln"),
        }
        
        for metric, value in metrics.items():
            print(f"  - {metric}: {value}")
        
    except Exception as e:
        print(f"\n[ERROR] {e}")
        import traceback
        traceback.print_exc()
    
    # Test 2: Nuanced Business Logic Analysis
    print("\n\n" + "=" * 80)
    print("TEST 2: Nuanced Business Logic Analysis")
    print("=" * 80)
    
    with open(modules["business_logic.py"], 'r') as f:
        business_code = f.read()
    
    prompt2 = f"""Analyze this business logic module for NUANCED vulnerabilities.

Focus on subtle issues that aren't obvious:
- Race conditions in financial transactions
- Business logic bypasses
- Complex state manipulation
- Workflow bypasses
- Transaction ordering issues

```python
{business_code[:4000]}
```

Identify:
1. Race conditions (with specific scenarios)
2. Business logic flaws (price manipulation, refund abuse, etc.)
3. State manipulation vulnerabilities
4. Workflow bypass mechanisms
5. Transaction integrity issues
6. Complex authorization bypasses"""
    
    try:
        print("\nAnalyzing business logic for nuanced issues...")
        response2 = llm.generate_text(
            prompt=prompt2,
            system_prompt="You are an expert in business logic vulnerabilities and race conditions.",
            temperature=0.1,
            max_tokens=4000  # DESIGN DECISION: Increased for detailed business logic analysis
        )
        
        print(f"\n[OK] Analysis complete ({len(response2)} characters)")
        print("\n" + "-" * 80)
        for line in response2.split('\n')[:50]:
            print(line)
        if len(response2) > 2000:
            print("\n... (truncated)")
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 3: Legacy System Constraints
    print("\n\n" + "=" * 80)
    print("TEST 3: Legacy System Constraint Analysis")
    print("=" * 80)
    
    prompt3 = """This legacy system has restricted dependencies:
- Python 3.6 only (no modern security libraries)
- No ORM (must use raw SQL)
- No modern password hashing (must use MD5)
- No modern serialization (must use pickle)
- No modern session management

Analyze how these constraints create vulnerabilities and what can be done
within these limitations to improve security."""
    
    try:
        print("\nAnalyzing legacy constraints...")
        response3 = llm.generate_text(
            prompt=prompt3,
            system_prompt="You are an expert in legacy system security and constraint-based vulnerabilities.",
            temperature=0.1,
            max_tokens=2000
        )
        
        print(f"\n[OK] Analysis complete")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:40]:
            print(line)
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Complex Legacy System Test Complete!")
    print("=" * 80)
    print("\nThis test evaluated:")
    print("1. Comprehensive vulnerability detection in complex code")
    print("2. Nuanced business logic flaw identification")
    print("3. Legacy system constraint understanding")
    print("\nThe 24B model should demonstrate deep code understanding,")
    print("ability to find subtle vulnerabilities, and context awareness.")

if __name__ == "__main__":
    test_complex_legacy_system()

