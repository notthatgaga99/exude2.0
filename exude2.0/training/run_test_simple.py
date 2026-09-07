"""
Simple runner for complex codebase test - shows output directly
Run this in your terminal to see real-time progress
"""

from test_complex_conflicted_codebase import ComplexCodebaseHandler

if __name__ == "__main__":
    print("=" * 80)
    print("STARTING COMPLEX CODEBASE TEST")
    print("=" * 80)
    print()
    print("This will:")
    print("  1. Create a complex multi-file codebase")
    print("  2. Run 5 security analysis queries")
    print("  3. Each query takes ~30-60 seconds")
    print("  4. Total time: ~5-10 minutes")
    print()
    print("Starting now...")
    print()
    
    handler = ComplexCodebaseHandler()
    results = handler.run_complex_tests()
    
    print()
    print("=" * 80)
    print("TEST COMPLETE!")
    print("=" * 80)



