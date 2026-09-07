"""Code Generation Challenges - Complex code generation tasks.

DESIGN DECISION: Test model's ability to generate complex, production-ready code
for challenging scenarios requiring deep understanding and creativity.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from shared.llm import get_llm_client

def test_code_generation():
    """Test complex code generation capabilities."""
    print("=" * 80)
    print("CODE GENERATION CHALLENGES - Complex Implementation Tasks")
    print("=" * 80)
    
    llm = get_llm_client()
    
    # Challenge 1: Generate Complete System from Requirements
    print("\n" + "=" * 80)
    print("CHALLENGE 1: Generate Complete System")
    print("=" * 80)
    
    challenge1 = """Generate a complete, production-ready distributed task queue system with:

Requirements:
1. Task queue with priority support
2. Multiple worker processes
3. Task retry with exponential backoff
4. Task result storage
5. Task cancellation
6. Progress tracking
7. Dead letter queue for failed tasks
8. Rate limiting per task type
9. Task dependencies (task A must complete before task B)
10. Distributed locking for critical sections
11. Health checks and monitoring
12. Graceful shutdown
13. Comprehensive error handling
14. Logging and metrics
15. Type hints throughout
16. Unit tests

Constraints:
- Python 3.8 only
- Standard library + one external library (your choice)
- Must be thread-safe
- Must handle 1000+ concurrent tasks
- Memory efficient

Generate the complete implementation with all modules, classes, and tests."""
    
    try:
        print("\nGenerating distributed task queue system...")
        response1 = llm.generate_text(
            prompt=challenge1,
            system_prompt="You are a senior software architect. Generate complete, production-ready systems with all required components, error handling, and tests.",
            temperature=0.1,
            max_tokens=8000
        )
        print(f"\n[OK] Generated ({len(response1)} chars)")
        print("\n" + "-" * 80)
        for line in response1.split('\n')[:100]:
            print(line)
        if len(response1) > 5000:
            print("\n... (truncated)")
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Challenge 2: Generate Wrapper for Legacy System
    print("\n\n" + "=" * 80)
    print("CHALLENGE 2: Legacy System Wrapper")
    print("=" * 80)
    
    challenge2 = """Create a modern wrapper for this legacy C library:

Legacy C API (via ctypes):
```c
// Global state, not thread-safe
void init_library();
void cleanup_library();
int process_data(char* input, int input_len, char* output, int* output_len);
int get_error_code();
char* get_error_message();
```

Requirements for wrapper:
1. Object-oriented Python interface
2. Thread-safe (multiple instances)
3. Context manager support
4. Exception-based error handling
5. Type hints
6. Automatic resource cleanup
7. Retry logic for transient errors
8. Logging
9. Performance monitoring
10. Unit tests with mocking

Generate complete wrapper implementation."""
    
    try:
        print("\nGenerating legacy wrapper...")
        response2 = llm.generate_text(
            prompt=challenge2,
            system_prompt="You are a Python expert. Create modern, Pythonic wrappers for legacy C libraries with proper resource management and error handling.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Generated")
        print("\n" + "-" * 80)
        for line in response2.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Challenge 3: Generate Data Pipeline
    print("\n\n" + "=" * 80)
    print("CHALLENGE 3: Complex Data Pipeline")
    print("=" * 80)
    
    challenge3 = """Generate a data processing pipeline that:

1. Reads from multiple sources (CSV, JSON, database, API)
2. Validates and cleans data
3. Transforms data (normalize, enrich, aggregate)
4. Handles schema evolution (fields added/removed)
5. Processes in parallel where possible
6. Handles failures gracefully (skip bad records, retry)
7. Tracks processing statistics
8. Supports streaming for large datasets
9. Writes to multiple sinks (database, file, API)
10. Provides progress tracking
11. Supports checkpointing/resume
12. Includes monitoring and alerting hooks

Constraints:
- Must work with 100GB+ datasets
- Memory limit: 4GB
- Must complete in reasonable time
- Handle network failures
- Handle schema mismatches

Generate complete pipeline implementation with all components."""
    
    try:
        print("\nGenerating data pipeline...")
        response3 = llm.generate_text(
            prompt=challenge3,
            system_prompt="You are a data engineering expert. Create scalable, robust data pipelines that handle large datasets, failures, and schema evolution.",
            temperature=0.1,
            max_tokens=8000
        )
        print(f"\n[OK] Generated")
        print("\n" + "-" * 80)
        for line in response3.split('\n')[:100]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Challenge 4: Generate Security Hardening Layer
    print("\n\n" + "=" * 80)
    print("CHALLENGE 4: Security Hardening Wrapper")
    print("=" * 80)
    
    challenge4 = """Create a security hardening wrapper for an existing insecure API:

Insecure API:
```python
def process_user_input(user_input: str) -> str:
    # No validation, no sanitization
    result = eval(user_input)  # Dangerous!
    return str(result)

def query_database(query: str):
    # SQL injection vulnerable
    cursor.execute(query)

def read_file(filename: str):
    # Path traversal vulnerable
    with open(filename) as f:
        return f.read()
```

Create a secure wrapper that:
1. Validates all inputs
2. Sanitizes user input
3. Prevents injection attacks
4. Implements rate limiting
5. Adds audit logging
6. Implements access control
7. Handles errors securely (no info leakage)
8. Adds input/output validation
9. Implements security headers
10. Includes security tests

Generate complete secure wrapper."""
    
    try:
        print("\nGenerating security wrapper...")
        response4 = llm.generate_text(
            prompt=challenge4,
            system_prompt="You are a security expert. Create secure wrappers that harden insecure APIs with validation, sanitization, and security controls.",
            temperature=0.1,
            max_tokens=6000
        )
        print(f"\n[OK] Generated")
        print("\n" + "-" * 80)
        for line in response4.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    # Challenge 5: Generate Compatibility Layer
    print("\n\n" + "=" * 80)
    print("CHALLENGE 5: Multi-Version Compatibility Layer")
    print("=" * 80)
    
    challenge5 = """Create a compatibility layer that allows code to work with multiple versions of a library:

Library versions:
- v1.0: Old API, deprecated methods
- v2.0: New API, breaking changes
- v3.0: Latest API, more breaking changes

Your code needs to work with all three versions.

Create a compatibility layer that:
1. Detects library version at runtime
2. Provides unified interface
3. Adapts calls to correct version
4. Handles missing features gracefully
5. Provides fallbacks
6. Logs version-specific behavior
7. Includes version detection tests
8. Works transparently

Generate complete compatibility layer."""
    
    try:
        print("\nGenerating compatibility layer...")
        response5 = llm.generate_text(
            prompt=challenge5,
            system_prompt="You are a software engineer expert in creating compatibility layers. Build adapters that work across multiple library versions seamlessly.",
            temperature=0.1,
            max_tokens=5000
        )
        print(f"\n[OK] Generated")
        print("\n" + "-" * 80)
        for line in response5.split('\n')[:80]:
            print(line)
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Code Generation Challenges Complete!")
    print("=" * 80)


if __name__ == "__main__":
    test_code_generation()

