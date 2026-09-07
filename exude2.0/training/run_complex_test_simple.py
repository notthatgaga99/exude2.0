"""
Simplified runner for complex codebase test with immediate output
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 80)
print("COMPLEX & CONFLICTED CODEBASE HANDLING TEST")
print("=" * 80)
print()

try:
    from test_complex_conflicted_codebase import ComplexCodebaseHandler
    
    print("✅ Import successful")
    print("Creating handler...")
    handler = ComplexCodebaseHandler()
    print("✅ Handler created")
    print()
    
    print("Running complex codebase tests...")
    print("(This may take several minutes due to LLM calls)")
    print()
    
    results = handler.run_complex_tests()
    
    print()
    print("=" * 80)
    print("TEST COMPLETED")
    print("=" * 80)
    print(f"Results saved to: complex_codebase_test_results.json")
    print()
    
except ImportError as e:
    print(f"❌ Import error: {e}")
    print("Please check that all dependencies are installed")
    sys.exit(1)
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)




