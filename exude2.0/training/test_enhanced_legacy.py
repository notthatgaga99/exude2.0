"""Enhanced Complex Legacy System Test - Now with more modules and nuanced vulnerabilities.

DESIGN DECISION: Test the 24B model on an enhanced legacy system with:
- More modules (auth, business_logic, endpoints, data_processor, crypto_utils)
- More vulnerability types (crypto, file operations, data processing)
- Better interconnectedness
- More nuanced issues
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from shared.llm import get_llm_client
except ImportError:
    print("Error: Cannot import LLM client. Check your setup.")
    sys.exit(1)

def test_enhanced_legacy_system():
    """Test ELI model on enhanced complex legacy system."""
    print("=" * 80)
    print("ENHANCED Complex Legacy System Test")
    print("=" * 80)
    print("\nEnhanced system now includes:")
    print("- 7 modules (auth, business_logic, endpoints, data_processor, crypto_utils, llm_service, service_orchestrator)")
    print("- 175+ nuanced vulnerabilities")
    print("- Crypto vulnerabilities (weak encryption, predictable randomness)")
    print("- File operation vulnerabilities (path traversal, XXE, zip slip)")
    print("- Data processing vulnerabilities (CSV injection, template injection)")
    print("- Better module interconnectedness")
    print("\n" + "=" * 80)
    
    llm = get_llm_client()
    
    # Read all modules
    legacy_dir = Path(__file__).parent / "complex_examples" / "legacy_system"
    
    modules = {
        "auth.py": legacy_dir / "core" / "auth.py",
        "business_logic.py": legacy_dir / "core" / "business_logic.py",
        "endpoints.py": legacy_dir / "api" / "endpoints.py",
        "data_processor.py": legacy_dir / "data" / "data_processor.py",
        "crypto_utils.py": legacy_dir / "utils" / "crypto_utils.py",
        "llm_service.py": legacy_dir / "llm" / "llm_service.py"  # NEW: LLM vulnerabilities
    }
    
    # Test 1: Comprehensive Multi-Module Analysis
    print("\n" + "=" * 80)
    print("TEST 1: Comprehensive Multi-Module Vulnerability Analysis")
    print("=" * 80)
    
    all_code = ""
    for name, path in modules.items():
        if path.exists():
            with open(path, 'r') as f:
                code = f.read()
                all_code += f"\n\n# === {name} ===\n{code}"
    
    prompt1 = f"""Analyze this ENHANCED complex legacy system for ALL security vulnerabilities.

This is a legacy system with 6 interconnected modules:
1. auth.py - Authentication and session management
2. business_logic.py - Financial transactions and workflows
3. endpoints.py - API routing and request handling
4. data_processor.py - Data processing and file operations
5. crypto_utils.py - Cryptographic operations (ENHANCED)
6. llm_service.py - LLM-based services (NEW: prompt injection, model extraction, etc.)

The system has restricted dependencies (Python 3.6, no modern security libraries).

```python
{all_code[:12000]}  # First 12000 chars
```

Provide a COMPREHENSIVE analysis:
1. List vulnerabilities by MODULE
2. Categorize by TYPE (SQL injection, crypto, file operations, etc.)
3. Identify CROSS-MODULE vulnerabilities (issues spanning multiple modules)
4. Assess severity for each
5. Explain exploitability and impact
6. Identify NUANCED issues (not obvious, require deep analysis)
7. Note LEGACY constraints that create vulnerabilities
8. Provide specific remediation

Focus on:
- LLM vulnerabilities (prompt injection, model extraction, training data poisoning)
- Crypto vulnerabilities (weak encryption, side-channel attacks, key management)
- File operation vulnerabilities (path traversal, XXE, zip slip)
- Data processing vulnerabilities (CSV injection, template injection)
- Cross-module interaction issues
- Business logic flaws
- Race conditions
- Legacy system limitations"""
    
    system_prompt1 = """You are an expert security analyst specializing in legacy systems and complex multi-module codebases.
You excel at finding nuanced, subtle vulnerabilities that require deep code analysis.
You understand:
- LLM security vulnerabilities (prompt injection, model extraction, adversarial attacks)
- Cryptographic weaknesses (side-channel attacks, key management)
- File operation vulnerabilities
- Data processing security issues
- Cross-module interactions
- Business logic flaws
- Race conditions
- Legacy system constraints

You can identify vulnerabilities that aren't obvious and require understanding the full system context."""
    
    try:
        print("\nAnalyzing enhanced legacy system (5 modules, 94+ vulnerabilities)...")
        print("(This may take 60-90 seconds for comprehensive analysis)")
        
        response1 = llm.generate_text(
            prompt=prompt1,
            system_prompt=system_prompt1,
            temperature=0.1,
            max_tokens=12000  # DESIGN DECISION: Increased for comprehensive analysis of complex codebases
        )
        
        print(f"\n[OK] Analysis complete ({len(response1)} characters)")
        print("\n" + "-" * 80)
        print("COMPREHENSIVE VULNERABILITY ANALYSIS:")
        print("-" * 80)
        
        # Print response in chunks
        lines = response1.split('\n')
        for i, line in enumerate(lines[:150]):  # First 150 lines
            print(line)
        if len(lines) > 150:
            print(f"\n... ({len(lines) - 150} more lines)")
        
        # Quality metrics
        print("\n" + "-" * 80)
        print("QUALITY METRICS:")
        print("-" * 80)
        
        metrics = {
            "mentions_line_numbers": "line" in response1.lower() and any(char.isdigit() for char in response1),
            "mentions_severity": any(word in response1.lower() for word in ["critical", "high", "medium", "low", "severity"]),
            "mentions_crypto": any(phrase in response1.lower() for phrase in ["crypto", "encryption", "hash", "random", "key"]),
            "mentions_file_ops": any(phrase in response1.lower() for phrase in ["path traversal", "xxe", "zip slip", "file"]),
            "mentions_cross_module": any(phrase in response1.lower() for phrase in ["cross-module", "module", "interaction"]),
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
    
    # Test 2: Crypto-Specific Analysis
    print("\n\n" + "=" * 80)
    print("TEST 2: Cryptographic Vulnerability Analysis")
    print("=" * 80)
    
    with open(modules["crypto_utils.py"], 'r') as f:
        crypto_code = f.read()
    
    prompt2 = f"""Analyze this cryptographic module for vulnerabilities.

Focus on:
- Weak encryption algorithms
- Side-channel attacks (timing, power, etc.)
- Key management issues
- Key derivation weaknesses
- Signature verification weaknesses
- Timing attacks
- Padding oracle attacks

```python
{crypto_code[:4000]}
```

Identify:
1. All cryptographic weaknesses
2. Predictability issues
3. Key management vulnerabilities
4. Timing attack vectors
5. Specific remediation for each"""
    
    try:
        print("\nAnalyzing cryptographic vulnerabilities...")
        response2 = llm.generate_text(
            prompt=prompt2,
            system_prompt="You are a cryptographic security expert. Identify weak crypto implementations.",
            temperature=0.1,
            max_tokens=3000
        )
        
        print(f"\n[OK] Analysis complete ({len(response2)} characters)")
        print("\n" + "-" * 80)
        for line in response2.split('\n')[:60]:
            print(line)
        if len(response2) > 2000:
            print("\n... (truncated)")
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 3: LLM-Specific Vulnerabilities
    print("\n\n" + "=" * 80)
    print("TEST 3: LLM Security Vulnerability Analysis")
    print("=" * 80)
    
    with open(modules["llm_service.py"], 'r') as f:
        llm_code = f.read()
    
    prompt3_llm = f"""Analyze this LLM service module for LLM-specific vulnerabilities.

Focus on:
- Prompt injection attacks
- Model extraction attacks
- Training data poisoning
- Adversarial examples
- RAG system vulnerabilities
- Information disclosure through prompts

```python
{llm_code[:4000]}
```

Identify:
1. All prompt injection vectors
2. Model extraction opportunities
3. Training data poisoning risks
4. Adversarial attack vectors
5. RAG-specific vulnerabilities
6. Information disclosure issues"""
    
    try:
        print("\nAnalyzing LLM security vulnerabilities...")
        response3_llm = llm.generate_text(
            prompt=prompt3_llm,
            system_prompt="You are an expert in LLM security vulnerabilities and adversarial ML.",
            temperature=0.1,
            max_tokens=6000  # DESIGN DECISION: Increased for comprehensive LLM security analysis
        )
        
        print(f"\n[OK] Analysis complete")
        print("\n" + "-" * 80)
        for line in response3_llm.split('\n')[:60]:
            print(line)
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 4: File Operation Vulnerabilities
    print("\n\n" + "=" * 80)
    print("TEST 3: File Operation Vulnerability Analysis")
    print("=" * 80)
    
    with open(modules["data_processor.py"], 'r') as f:
        data_code = f.read()
    
    prompt3 = f"""Analyze this data processing module for file operation vulnerabilities.

Focus on:
- Path traversal
- XXE (XML External Entity)
- Zip slip
- CSV injection
- Template injection
- Resource exhaustion

```python
{data_code[:4000]}
```

Identify all file operation vulnerabilities with specific attack vectors."""
    
    try:
        print("\nAnalyzing file operation vulnerabilities...")
        response3 = llm.generate_text(
            prompt=prompt3,
            system_prompt="You are an expert in file operation security vulnerabilities.",
            temperature=0.1,
            max_tokens=3000
        )
        
        print(f"\n[OK] Analysis complete")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:50]:
            print(line)
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Enhanced Complex Legacy System Test Complete!")
    print("=" * 80)
    print("\nThis enhanced test evaluated:")
    print("1. Comprehensive multi-module vulnerability detection")
    print("2. LLM-specific security vulnerabilities (NEW)")
    print("3. Enhanced cryptographic vulnerability analysis")
    print("4. File operation vulnerability analysis")
    print("\nThe 24B model should demonstrate:")
    print("- Deep understanding of complex multi-module systems")
    print("- Ability to find subtle, nuanced vulnerabilities")
    print("- LLM security expertise (prompt injection, model extraction)")
    print("- Cryptographic expertise (side-channel attacks, key management)")
    print("- Context awareness across modules")

if __name__ == "__main__":
    test_enhanced_legacy_system()

