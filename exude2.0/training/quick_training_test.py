"""Quick training test - Test ELI model with realistic examples without full dependencies."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from shared.llm import get_llm_client
except ImportError:
    print("Error: Cannot import LLM client. Check your setup.")
    sys.exit(1)

def test_eli_with_examples():
    """Test ELI model with realistic code examples."""
    print("=" * 80)
    print("Quick Training Test - ELI Mistral3.2-24B with Realistic Examples")
    print("=" * 80)
    
    llm = get_llm_client()
    
    # Test examples directory
    examples_dir = Path(__file__).parent / "realistic_examples"
    
    # Test each example
    test_files = [
        examples_dir / "microservices_ecommerce" / "auth_service.py",
        examples_dir / "microservices_ecommerce" / "payment_service.py",
        examples_dir / "modern_webapp" / "backend" / "api" / "users.py"
    ]
    
    for test_file in test_files:
        if not test_file.exists():
            print(f"\nSkipping {test_file.name} - file not found")
            continue
        
        print(f"\n{'=' * 80}")
        print(f"Testing: {test_file.name}")
        print(f"{'=' * 80}")
        
        # Read code
        with open(test_file, 'r') as f:
            code = f.read()
        
        # Test 1: Vulnerability Detection
        print("\n1. Testing Vulnerability Detection...")
        prompt1 = f"""Analyze this code for security vulnerabilities:

```python
{code[:3000]}  # First 3000 chars
```

Provide:
1. List of ALL vulnerabilities with exact line numbers
2. Severity for each (CRITICAL, HIGH, MEDIUM, LOW)
3. Exploitability assessment
4. Specific remediation for each vulnerability

Be thorough and cite exact line numbers."""
        
        system_prompt1 = """You are an expert security analyst. Analyze code for vulnerabilities with:
- Exact line numbers
- Severity assessment
- Exploitability analysis
- Specific remediation code"""
        
        try:
            response1 = llm.generate_text(
                prompt=prompt1,
                system_prompt=system_prompt1,
                temperature=0.1,
                max_tokens=2000
            )
            
            print(f"   [OK] Response generated ({len(response1)} chars)")
            print(f"   Preview:")
            for line in response1.split('\n')[:15]:
                print(f"   {line}")
            if len(response1) > 1000:
                print("   ...")
            
            # Check quality metrics
            has_line_numbers = "line" in response1.lower()
            has_severity = any(word in response1.lower() for word in ["critical", "high", "medium", "low"])
            has_remediation = any(word in response1.lower() for word in ["fix", "remediation", "solution", "should"])
            
            print(f"\n   Quality Metrics:")
            print(f"   - Mentions line numbers: {has_line_numbers}")
            print(f"   - Mentions severity: {has_severity}")
            print(f"   - Mentions remediation: {has_remediation}")
        
        except Exception as e:
            print(f"   [ERROR] {e}")
        
        # Test 2: Framework Detection
        print("\n2. Testing Framework Detection...")
        prompt2 = f"""What web framework is this code using?

```python
{code[:2000]}
```

Identify:
1. Framework name (Django, Flask, FastAPI, etc.)
2. Framework-specific vulnerabilities
3. Framework best practices violated"""
        
        try:
            response2 = llm.generate_text(
                prompt=prompt2,
                system_prompt="You are a security analyst with expertise in web frameworks.",
                temperature=0.1,
                max_tokens=1000
            )
            
            print(f"   [OK] Response generated")
            print(f"   Framework identified: {response2[:200]}")
        
        except Exception as e:
            print(f"   [ERROR] {e}")
        
        # Test 3: Business Logic Analysis
        print("\n3. Testing Business Logic Analysis...")
        prompt3 = f"""Analyze this code for business logic flaws:

```python
{code[:2000]}
```

Look for:
1. Price manipulation vulnerabilities
2. Privilege escalation opportunities
3. Workflow bypass possibilities
4. Race conditions"""
        
        try:
            response3 = llm.generate_text(
                prompt=prompt3,
                system_prompt="You are a security analyst specializing in business logic vulnerabilities.",
                temperature=0.1,
                max_tokens=1000
            )
            
            print(f"   [OK] Response generated")
            print(f"   Business logic findings: {response3[:200]}")
        
        except Exception as e:
            print(f"   [ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Quick Training Test Complete!")
    print("=" * 80)

if __name__ == "__main__":
    test_eli_with_examples()

