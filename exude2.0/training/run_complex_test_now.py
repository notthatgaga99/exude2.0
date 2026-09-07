"""
Run complex codebase test with immediate output
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from training.test_complex_conflicted_codebase import ComplexCodebaseHandler

if __name__ == "__main__":
    print("Starting complex codebase test...")
    print()
    
    handler = ComplexCodebaseHandler()
    results = handler.run_complex_tests()
    
    print()
    print("=" * 80)
    print("TEST COMPLETED")
    print("=" * 80)
    print()
    print("Check 'complex_codebase_test_results.json' for full results.")



