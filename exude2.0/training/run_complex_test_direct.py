"""
Run complex codebase test with direct output to console and file
"""

import sys
import json
from pathlib import Path
from datetime import datetime

# Add parent directory to path for shared modules
sys.path.insert(0, str(Path(__file__).parent.parent))

# Import directly since we're in the training directory
from test_complex_conflicted_codebase import ComplexCodebaseHandler

# Output file
output_file = Path(__file__).parent / "complex_test_output.txt"

def log_and_print(message):
    """Print to console and write to file"""
    print(message)
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(f"{message}\n")

if __name__ == "__main__":
    # Clear output file
    if output_file.exists():
        output_file.unlink()
    
    log_and_print("=" * 80)
    log_and_print(f"COMPLEX CODEBASE TEST - Started at {datetime.now()}")
    log_and_print("=" * 80)
    log_and_print("")
    
    try:
        handler = ComplexCodebaseHandler()
        results = handler.run_complex_tests()
        
        log_and_print("")
        log_and_print("=" * 80)
        log_and_print("TEST COMPLETED SUCCESSFULLY")
        log_and_print("=" * 80)
        log_and_print("")
        log_and_print(f"Results saved to: complex_codebase_test_results.json")
        log_and_print(f"Output log saved to: {output_file}")
        
    except Exception as e:
        error_msg = f"ERROR: {str(e)}"
        log_and_print("")
        log_and_print("=" * 80)
        log_and_print("TEST FAILED")
        log_and_print("=" * 80)
        log_and_print(error_msg)
        import traceback
        log_and_print(traceback.format_exc())
        raise

