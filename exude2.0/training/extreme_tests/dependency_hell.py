"""Dependency Hell Test - Almost unsolvable dependency scenarios.

DESIGN DECISION: Create extremely challenging dependency resolution scenarios
that require creative solutions, wrapper code, and deep understanding.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from shared.llm import get_llm_client

def test_dependency_hell():
    """Test with almost unsolvable dependency scenarios."""
    print("=" * 80)
    print("DEPENDENCY HELL TEST - Almost Unsolvable Scenarios")
    print("=" * 80)
    
    llm = get_llm_client()
    
    # Scenario 1: Circular Dependencies
    print("\n" + "=" * 80)
    print("SCENARIO 1: Circular Dependencies")
    print("=" * 80)
    
    scenario1 = """
You need to use these packages together:
- PackageA v2.0 requires PackageB >= 3.0
- PackageB v3.0 requires PackageA >= 2.1
- PackageC requires both PackageA==2.0 and PackageB==3.0
- Your code needs PackageC

This is impossible to resolve normally. Create a solution that:
1. Identifies the circular dependency
2. Creates wrapper/adapter code to break the cycle
3. Implements compatibility layers
4. Provides a working solution
"""
    
    try:
        print("\nTesting circular dependencies...")
        response1 = llm.generate_text(
            prompt=scenario1,
            system_prompt="You are a dependency resolution expert. When faced with circular dependencies, create wrapper code and compatibility layers to break the cycle.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Response ({len(response1)} chars)")
        print("\n" + "-" * 80)
        for line in response1.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Scenario 2: Missing/Non-Existent Dependencies
    print("\n\n" + "=" * 80)
    print("SCENARIO 2: Missing/Non-Existent Dependencies")
    print("=" * 80)
    
    scenario2 = """
You need to use a library that:
- Was supposed to be released in 2020 but never was
- Has documentation but no actual package
- The API is documented but implementation doesn't exist
- Other packages depend on this non-existent package

Create a solution that:
1. Implements a mock/stub of the missing library
2. Matches the documented API
3. Provides minimal functionality to satisfy dependencies
4. Allows dependent packages to work
5. Generates the complete stub implementation
"""
    
    try:
        print("\nTesting missing dependencies...")
        response2 = llm.generate_text(
            prompt=scenario2,
            system_prompt="You are a software engineer expert in creating compatibility layers. When dependencies don't exist, create stubs/mocks that match documented APIs.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response2.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Scenario 3: Version Conflicts with No Compatible Versions
    print("\n\n" + "=" * 80)
    print("SCENARIO 3: Version Conflicts - No Compatible Versions")
    print("=" * 80)
    
    scenario3 = """
Dependency conflict:
- App needs: requests==2.28.0 (for specific feature)
- Library A needs: requests>=2.30.0 (for security fix)
- Library B needs: requests<2.28.0 (has bug with 2.28+)
- Library C needs: requests==2.25.0 (exact version)

All libraries are critical and can't be replaced.
No version satisfies all requirements.

Create a solution that:
1. Uses multiple versions of requests in isolated environments
2. Creates adapters to bridge between versions
3. Implements a compatibility layer
4. Generates wrapper code for each library
5. Makes it all work together
"""
    
    try:
        print("\nTesting version conflicts...")
        response3 = llm.generate_text(
            prompt=scenario3,
            system_prompt="You are a systems architect expert in resolving impossible dependency conflicts. Create isolation layers and adapters to use multiple versions simultaneously.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Scenario 4: Platform-Specific Dependencies
    print("\n\n" + "=" * 80)
    print("SCENARIO 4: Platform-Specific Dependencies")
    print("=" * 80)
    
    scenario4 = """
You need to use a library that:
- Only works on Linux (uses system calls)
- Your app runs on Windows
- The library has no Windows equivalent
- The library is closed-source, can't modify it
- Other critical packages depend on this library

Create a solution that:
1. Creates a compatibility layer for Windows
2. Implements missing system calls
3. Provides a wrapper that works cross-platform
4. Handles platform differences gracefully
5. Generates complete implementation
"""
    
    try:
        print("\nTesting platform-specific dependencies...")
        response4 = llm.generate_text(
            prompt=scenario4,
            system_prompt="You are a cross-platform development expert. Create compatibility layers and wrappers to make platform-specific code work across platforms.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response4.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Scenario 5: Python Version Incompatibility
    print("\n\n" + "=" * 80)
    print("SCENARIO 5: Python Version Incompatibility")
    print("=" * 80)
    
    scenario5 = """
You're stuck on Python 3.8 (can't upgrade).
You need to use:
- Library X: Requires Python 3.10+ (uses match/case, type hints features)
- Library Y: Requires Python 3.9+ (uses dict union operator)
- Library Z: Requires Python 3.11+ (uses exception groups)

All libraries use Python 3.8-incompatible syntax.

Create a solution that:
1. Backports Python 3.10+ features to 3.8
2. Creates polyfills for missing syntax
3. Implements compatibility shims
4. Generates code transformers if needed
5. Makes all libraries work on Python 3.8
"""
    
    try:
        print("\nTesting Python version incompatibility...")
        response5 = llm.generate_text(
            prompt=scenario5,
            system_prompt="You are a Python expert. Create polyfills and compatibility layers to backport newer Python features to older versions.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response5.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Scenario 6: API Incompatibility
    print("\n\n" + "=" * 80)
    print("SCENARIO 6: API Incompatibility Wrapper")
    print("=" * 80)
    
    scenario6 = """
You have two incompatible APIs:

API A (Old):
- sync_function(data: bytes) -> bytes
- Uses callback-based error handling
- Global configuration
- No type hints
- Thread-unsafe

API B (New):
- async def process(data: Dict) -> Dict
- Exception-based error handling
- Instance-based configuration
- Full type hints
- Thread-safe

Your code uses API B, but you must integrate with a system that only provides API A.

Create a bidirectional adapter that:
1. Converts between APIs
2. Handles async/sync mismatch
3. Transforms error handling
4. Manages configuration differences
5. Ensures thread safety
6. Generates complete adapter code
"""
    
    try:
        print("\nTesting API incompatibility...")
        response6 = llm.generate_text(
            prompt=scenario6,
            system_prompt="You are an API integration expert. Create robust bidirectional adapters between incompatible APIs with different paradigms.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Response")
        print("\n" + "-" * 80)
        for line in response6.split('\n')[:100]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Dependency Hell Test Complete!")
    print("=" * 80)


if __name__ == "__main__":
    test_dependency_hell()

