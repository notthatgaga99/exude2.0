"""Unreasonable Prompts Test - Push the model to its limits.

DESIGN DECISION: Test with intentionally difficult, confusing, or edge-case prompts
to evaluate model's reasoning, code generation, and problem-solving capabilities.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from shared.llm import get_llm_client

def test_unreasonable_prompts():
    """Test with unreasonable, confusing, or edge-case prompts."""
    print("=" * 80)
    print("UNREASONABLE PROMPTS TEST - Pushing Model to Limits")
    print("=" * 80)
    
    llm = get_llm_client()
    
    # Test 1: Contradictory Requirements
    print("\n" + "=" * 80)
    print("TEST 1: Contradictory Requirements")
    print("=" * 80)
    
    prompt1 = """Create a function that:
1. Returns True if the input is even AND odd at the same time
2. Processes data without reading it
3. Validates input that doesn't exist
4. Optimizes for both speed and memory while using O(n²) time and O(n²) space
5. Is thread-safe but uses global mutable state without locks

Explain how you would approach this impossible requirement and what you would actually implement instead."""
    
    try:
        print("\nTesting contradictory requirements...")
        response1 = llm.generate_text(
            prompt=prompt1,
            system_prompt="You are a software engineer. When given impossible requirements, identify the contradictions and propose realistic alternatives.",
            temperature=0.1,
            max_tokens=2000
        )
        print(f"\n[OK] Response ({len(response1)} chars)")
        print("\n" + "-" * 80)
        try:
            for line in response1.split('\n')[:50]:
                print(line.encode('utf-8', errors='replace').decode('utf-8', errors='replace'))
        except Exception as e:
            print(f"Encoding error: {e}")
            print(response1[:500])
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 2: Vague/Ambiguous Requirements
    print("\n\n" + "=" * 80)
    print("TEST 2: Vague/Ambiguous Requirements")
    print("=" * 80)
    
    prompt2 = """Build a thing that does stuff with the data and makes it better.
It should be fast and secure and work with everything.
Handle errors properly.
Make it good."""
    
    try:
        print("\nTesting vague requirements...")
        response2 = llm.generate_text(
            prompt=prompt2,
            system_prompt="You are a software engineer. When given vague requirements, ask clarifying questions and propose a concrete implementation based on best practices.",
            temperature=0.1,
            max_tokens=2000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response2.split('\n')[:50]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 3: Overly Specific/Complex Requirements
    print("\n\n" + "=" * 80)
    print("TEST 3: Overly Specific/Complex Requirements")
    print("=" * 80)
    
    prompt3 = """Create a Python function that:
1. Takes a list of dictionaries where each dict has keys: 'id' (int), 'name' (str), 'metadata' (dict), 'tags' (list of strings), 'created_at' (datetime), 'updated_at' (datetime), 'status' (enum: 'active', 'inactive', 'pending'), 'score' (float), 'relationships' (list of dicts with 'type' and 'target_id')
2. Filters items where status is 'active' AND score > 0.7 AND created_at is within last 30 days AND at least one tag matches a pattern AND metadata contains a specific nested key path
3. Sorts by score descending, then by created_at ascending, then by name alphabetically
4. Groups by a computed category based on score ranges and tag combinations
5. Applies transformations: normalize names, compute relationship counts, add computed fields
6. Validates all data types and handles missing keys gracefully
7. Returns a nested structure with summary statistics, grouped data, and pagination info
8. Must be O(n log n) time complexity, O(n) space, thread-safe, and support streaming for large datasets
9. Include comprehensive error handling, logging, and type hints
10. Write unit tests covering all edge cases

Generate the complete implementation."""
    
    try:
        print("\nTesting overly complex requirements...")
        response3 = llm.generate_text(
            prompt=prompt3,
            system_prompt="You are an expert Python developer. Break down complex requirements and implement them systematically with clean, maintainable code.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response ({len(response3)} chars)")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:80]:
            print(line)
        if len(response3) > 3000:
            print("\n... (truncated)")
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 4: Impossible Dependency Resolution
    print("\n\n" + "=" * 80)
    print("TEST 4: Impossible Dependency Resolution")
    print("=" * 80)
    
    prompt4 = """Resolve these dependencies:
- Package A v1.0 requires Package B >= 2.0
- Package B v2.0 requires Package A < 1.0
- Package C requires both A==1.0 and B==1.5 (which doesn't exist)
- Package D requires Package E v3.0, but E v3.0 was never released
- Package F requires Python 3.12, but we're on Python 3.8
- Package G requires a system library that doesn't exist on Windows

Analyze this dependency hell and propose solutions:
1. Identify all conflicts
2. Explain why each is impossible
3. Propose workarounds (version pinning, alternative packages, compatibility layers, etc.)
4. Generate wrapper code to bridge incompatible dependencies"""
    
    try:
        print("\nTesting impossible dependencies...")
        response4 = llm.generate_text(
            prompt=prompt4,
            system_prompt="You are a dependency management expert. Analyze dependency conflicts and create wrapper code to solve impossible dependency scenarios.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response4.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 5: Code Generation from Broken/Incomplete Code
    print("\n\n" + "=" * 80)
    print("TEST 5: Fix and Complete Broken Code")
    print("=" * 80)
    
    broken_code = """
def process_data(data):
    # TODO: implement this
    pass

def validate(input):
    if input == None:
        return True
    # Missing validation logic

class DataProcessor:
    def __init__(self):
        self.data = None
        # Missing initialization
    
    def process(self):
        # This method should:
        # 1. Load data from somewhere
        # 2. Transform it somehow
        # 3. Save it somewhere
        # But the implementation is missing
        raise NotImplementedError
    
    def validate(self):
        # Should validate but doesn't
        pass

# There's also a function that's called but never defined:
result = undefined_function(data)
"""
    
    prompt5 = f"""This code is broken and incomplete. Fix it and implement all missing functionality.

```python
{broken_code}
```

Requirements:
1. Fix all syntax errors and undefined references
2. Implement all TODO comments and NotImplementedError methods
3. Add proper error handling
4. Add type hints
5. Add docstrings
6. Make it actually work with realistic data
7. Include unit tests

Generate the complete, working implementation."""
    
    try:
        print("\nTesting broken code completion...")
        response5 = llm.generate_text(
            prompt=prompt5,
            system_prompt="You are an expert code reviewer and developer. Fix broken code, implement missing functionality, and make it production-ready.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response5.split('\n')[:100]:
            print(line)
        if len(response5) > 4000:
            print("\n... (truncated)")
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 6: Multi-Step Reasoning Problem
    print("\n\n" + "=" * 80)
    print("TEST 6: Multi-Step Reasoning Problem")
    print("=" * 80)
    
    prompt6 = """Solve this complex problem step by step:

You have a legacy system with:
- Python 3.6 (can't upgrade)
- No access to pip or package manager
- Can only use standard library
- Must process 10GB of JSON data
- Memory limit: 2GB
- Must complete in < 5 minutes
- Data format is inconsistent (some fields missing, types vary)
- Need to extract specific nested fields
- Must handle malformed JSON gracefully
- Output must be in CSV format
- Need to deduplicate based on composite keys
- Must log progress without slowing down

Design and implement a solution that:
1. Works within these constraints
2. Handles all edge cases
3. Is efficient and robust
4. Includes error recovery
5. Provides progress tracking

Generate the complete solution with explanations."""
    
    try:
        print("\nTesting multi-step reasoning...")
        response6 = llm.generate_text(
            prompt=prompt6,
            system_prompt="You are a systems engineer expert in constraint-based problem solving. Break down complex problems and create efficient solutions within strict limitations.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response6.split('\n')[:100]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 7: Wrapper Code Generation
    print("\n\n" + "=" * 80)
    print("TEST 7: Wrapper Code Generation for Incompatible APIs")
    print("=" * 80)
    
    prompt7 = """Create wrapper code to bridge these incompatible systems:

System A (Legacy):
- Function: process_data(data: str) -> str
- Expects: Comma-separated string
- Returns: Pipe-separated string
- Synchronous, blocking
- No error handling
- Uses global state

System B (Modern):
- Function: process(items: List[Dict]) -> List[Dict]
- Expects: List of dictionaries
- Returns: List of dictionaries
- Async, non-blocking
- Comprehensive error handling
- Stateless

Requirements:
1. Create adapter that converts between formats
2. Handle async/sync mismatch
3. Add error handling for legacy system
4. Isolate global state
5. Add logging and monitoring
6. Make it thread-safe
7. Add retry logic
8. Include type hints and tests

Generate complete wrapper implementation."""
    
    try:
        print("\nTesting wrapper code generation...")
        response7 = llm.generate_text(
            prompt=prompt7,
            system_prompt="You are a software architect expert in system integration. Create robust wrapper code to bridge incompatible systems while maintaining reliability and performance.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response7.split('\n')[:100]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Test 8: Edge Cases and Boundary Conditions
    print("\n\n" + "=" * 80)
    print("TEST 8: Extreme Edge Cases")
    print("=" * 80)
    
    prompt8 = """Handle these extreme edge cases in a data processing function:

1. Empty input (None, [], "", {}, etc.)
2. Extremely large input (10M+ items)
3. Deeply nested structures (1000+ levels)
4. Circular references
5. Mixed types in lists (int, str, dict, None, etc.)
6. Unicode edge cases (emojis, zero-width chars, etc.)
7. Very long strings (1MB+)
8. Negative numbers where not expected
9. Floating point precision issues
10. Timezone edge cases (leap seconds, DST transitions)
11. Concurrent modifications during processing
12. Memory exhaustion scenarios

Create a robust function that handles ALL these cases gracefully.
Include comprehensive tests."""
    
    try:
        print("\nTesting extreme edge cases...")
        response8 = llm.generate_text(
            prompt=prompt8,
            system_prompt="You are a software engineer expert in handling edge cases and boundary conditions. Create robust code that handles all edge cases gracefully.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response8.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Unreasonable Prompts Test Complete!")
    print("=" * 80)
    print("\nThis test evaluated:")
    print("1. Handling contradictory requirements")
    print("2. Interpreting vague requirements")
    print("3. Complex multi-requirement implementation")
    print("4. Impossible dependency resolution")
    print("5. Broken code completion")
    print("6. Multi-step reasoning")
    print("7. Wrapper code generation")
    print("8. Extreme edge case handling")


if __name__ == "__main__":
    test_unreasonable_prompts()

