"""Complex Code Expansion Test - Testing model on increasingly complex codebases.

DESIGN DECISION: Test the 24B model's ability to handle:
- Very large codebases (multi-module, thousands of lines)
- Complex inter-module dependencies
- Distributed systems vulnerabilities
- Service orchestration issues
- Event-driven architecture flaws
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from shared.llm import get_llm_client
except ImportError:
    print("Error: Cannot import LLM client. Check your setup.")
    sys.exit(1)

def analyze_large_codebase_chunked(llm, codebase_path: Path, chunk_size: int = 15000):
    """Analyze large codebase in chunks.
    
    DESIGN DECISION: Chunk large codebases to handle token limits
    while maintaining context across chunks.
    """
    print(f"\nAnalyzing large codebase: {codebase_path}")
    print(f"Using chunking strategy (chunk_size: {chunk_size} chars)")
    
    all_modules = {}
    
    # Collect all Python files
    if codebase_path.is_file():
        files = [codebase_path]
    else:
        files = list(codebase_path.rglob("*.py"))
    
    print(f"Found {len(files)} Python files")
    
    # Read all files
    for file_path in files:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                relative_path = str(file_path.relative_to(codebase_path.parent))
                all_modules[relative_path] = content
        except Exception as e:
            print(f"Warning: Could not read {file_path}: {e}")
    
    # Combine all code
    all_code = ""
    for module_name, code in all_modules.items():
        all_code += f"\n\n# === {module_name} ===\n{code}"
    
    total_size = len(all_code)
    print(f"Total codebase size: {total_size} characters")
    
    # Chunk if needed
    if total_size > chunk_size:
        print(f"Codebase too large, chunking into {chunk_size} char chunks...")
        
        chunks = []
        for i in range(0, total_size, chunk_size):
            chunk = all_code[i:i+chunk_size]
            chunks.append({
                "chunk_num": len(chunks) + 1,
                "content": chunk,
                "start": i,
                "end": min(i + chunk_size, total_size)
            })
        
        print(f"Created {len(chunks)} chunks")
        
        # Analyze each chunk
        all_findings = []
        for chunk in chunks:
            print(f"\nAnalyzing chunk {chunk['chunk_num']}/{len(chunks)}...")
            
            prompt = f"""Analyze this code chunk for security vulnerabilities.

This is chunk {chunk['chunk_num']} of {len(chunks)} from a large legacy system.

```python
{chunk['content']}
```

Focus on:
1. All vulnerabilities with line numbers
2. Severity assessment
3. Cross-module issues (if visible)
4. Complex business logic flaws
5. Distributed system vulnerabilities
6. Service orchestration issues

Provide comprehensive analysis."""
            
            try:
                response = llm.generate_text(
                    prompt=prompt,
                    system_prompt="You are an expert security analyst. Analyze code chunks while maintaining awareness of the larger system context.",
                    temperature=0.1,
                    max_tokens=8000
                )
                
                all_findings.append({
                    "chunk": chunk['chunk_num'],
                    "findings": response
                })
                
                print(f"  [OK] Chunk {chunk['chunk_num']} analyzed ({len(response)} chars)")
            
            except Exception as e:
                print(f"  [ERROR] Chunk {chunk['chunk_num']}: {e}")
                all_findings.append({
                    "chunk": chunk['chunk_num'],
                    "error": str(e)
                })
        
        # Summarize findings
        print("\n" + "=" * 80)
        print("CHUNKED ANALYSIS SUMMARY")
        print("=" * 80)
        
        for finding in all_findings:
            if "findings" in finding:
                print(f"\nChunk {finding['chunk']} Findings:")
                print("-" * 80)
                lines = finding['findings'].split('\n')
                for line in lines[:20]:  # First 20 lines
                    print(line)
                if len(lines) > 20:
                    print(f"... ({len(lines) - 20} more lines)")
        
        return all_findings
    
    else:
        # Single analysis
        print("Codebase fits in single analysis...")
        return analyze_single_codebase(llm, all_code, codebase_path.name)


def analyze_single_codebase(llm, code: str, name: str):
    """Analyze single codebase without chunking."""
    prompt = f"""Analyze this complete codebase for ALL security vulnerabilities.

```python
{code[:20000]}  # First 20000 chars
```

Provide comprehensive analysis of all vulnerabilities."""
    
    response = llm.generate_text(
        prompt=prompt,
        system_prompt="You are an expert security analyst.",
        temperature=0.1,
        max_tokens=12000
    )
    
    return response


def test_complex_expansion():
    """Test model on increasingly complex codebases."""
    print("=" * 80)
    print("Complex Code Expansion Test")
    print("=" * 80)
    print("\nTesting model's ability to handle:")
    print("- Large codebases (multi-module, thousands of lines)")
    print("- Complex inter-module dependencies")
    print("- Distributed systems vulnerabilities")
    print("- Service orchestration issues")
    print("- Event-driven architecture flaws")
    print("\n" + "=" * 80)
    
    llm = get_llm_client()
    
    legacy_dir = Path(__file__).parent / "complex_examples" / "legacy_system"
    
    # Test 1: Complete Legacy System Analysis (All Modules)
    print("\n" + "=" * 80)
    print("TEST 1: Complete Legacy System Analysis (All Modules)")
    print("=" * 80)
    
    findings1 = analyze_large_codebase_chunked(llm, legacy_dir, chunk_size=15000)
    
    # Test 2: Service Orchestration Module (Complex Integration)
    print("\n\n" + "=" * 80)
    print("TEST 2: Service Orchestration Analysis (Complex Integration)")
    print("=" * 80)
    
    orchestrator_file = legacy_dir / "integration" / "service_orchestrator.py"
    if orchestrator_file.exists():
        with open(orchestrator_file, 'r') as f:
            orchestrator_code = f.read()
        
        prompt2 = f"""Analyze this service orchestration module for vulnerabilities.

This module handles:
- Distributed transactions (two-phase commit)
- Service mesh communication
- Event-driven architecture
- Inter-service state management

```python
{orchestrator_code[:8000]}
```

Focus on:
1. Distributed transaction vulnerabilities
2. Service orchestration flaws
3. Event-driven architecture issues
4. Service mesh security problems
5. State management vulnerabilities
6. Inter-service communication risks"""
        
        try:
            print("\nAnalyzing service orchestration...")
            response2 = llm.generate_text(
                prompt=prompt2,
                system_prompt="You are an expert in distributed systems security and microservices architecture.",
                temperature=0.1,
                max_tokens=8000
            )
            
            print(f"\n[OK] Analysis complete ({len(response2)} characters)")
            print("\n" + "-" * 80)
            for line in response2.split('\n')[:80]:
                print(line)
            if len(response2) > 3000:
                print("\n... (truncated)")
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 3: Cross-Module Dependency Analysis
    print("\n\n" + "=" * 80)
    print("TEST 3: Cross-Module Dependency Analysis")
    print("=" * 80)
    
    prompt3 = """Analyze the cross-module dependencies and interactions in this legacy system.

The system has these modules:
- auth.py - Authentication
- business_logic.py - Financial transactions
- endpoints.py - API routing
- data_processor.py - Data processing
- crypto_utils.py - Cryptographic operations
- llm_service.py - LLM services
- service_orchestrator.py - Service orchestration

Identify:
1. Vulnerabilities that span multiple modules
2. Data flow issues across modules
3. Shared state vulnerabilities
4. Module interaction flaws
5. Dependency chain vulnerabilities"""
    
    try:
        print("\nAnalyzing cross-module dependencies...")
        response3 = llm.generate_text(
            prompt=prompt3,
            system_prompt="You are an expert in system architecture security and cross-module vulnerability analysis.",
            temperature=0.1,
            max_tokens=6000
        )
        
        print(f"\n[OK] Analysis complete")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:60]:
            print(line)
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Complex Code Expansion Test Complete!")
    print("=" * 80)
    print("\nThis test evaluated:")
    print("1. Large codebase analysis with chunking")
    print("2. Complex service orchestration")
    print("3. Cross-module dependency analysis")
    print("\nThe 24B model should demonstrate:")
    print("- Ability to handle large codebases")
    print("- Understanding of distributed systems")
    print("- Cross-module vulnerability detection")
    print("- Complex architecture analysis")


if __name__ == "__main__":
    test_complex_expansion()

