"""
Run tests with file output for Windows PowerShell compatibility
"""

import sys
import logging
from pathlib import Path
from datetime import datetime

# Setup logging to file
log_file = "test_execution.log"
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_file, encoding='utf-8'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

def main():
    """Run tests and write output to file"""
    output_file = open("test_run_output.txt", "w", encoding="utf-8")
    
    def log(msg):
        print(msg)
        output_file.write(msg + "\n")
        output_file.flush()
        logger.info(msg)
    
    log("=" * 70)
    log("ENHANCED AUTOGEN SECURITY SYSTEM - TEST EXECUTION")
    log("=" * 70)
    log(f"Started at: {datetime.now()}")
    log("")
    
    # Check imports
    log("Step 1: Checking imports...")
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        log("✅ Enhanced AutoGen System imported")
    except ImportError as e:
        log(f"❌ Import error: {e}")
        log("   Note: This is expected if AutoGen is not installed")
        log("   Install with: pip install pyautogen")
        output_file.close()
        return
    
    try:
        from training.comprehensive_test_suite import ComprehensiveTestSuite
        log("✅ Comprehensive Test Suite imported")
    except ImportError as e:
        log(f"❌ Import error: {e}")
        log(f"   Error details: {str(e)}")
        import traceback
        log(traceback.format_exc())
        output_file.close()
        return
    
    # Check if test codebases exist
    log("")
    log("Step 2: Checking test codebases...")
    test_codebase_path = Path("training/test_codebases/poor_codebase")
    if test_codebase_path.exists():
        log(f"✅ Test codebase found: {test_codebase_path}")
    else:
        log(f"⚠️  Test codebase not found: {test_codebase_path}")
        log("   Tests may still run but with limited codebase analysis")
    
    # Try to run a simple test
    log("")
    log("Step 3: Running simple system test...")
    try:
        # Test if we can create the system (may fail if AutoGen not installed)
        try:
            system = EnhancedAutoGenSecuritySystem()
            log("✅ Enhanced AutoGen System initialized successfully")
            log(f"   Agents created: {len(system.agents)}")
        except ImportError as e:
            log(f"⚠️  AutoGen not available: {e}")
            log("   Install with: pip install pyautogen")
            log("   Core components can still be tested")
        except Exception as e:
            log(f"⚠️  System initialization issue: {e}")
            log("   This may be expected if config/credentials are missing")
        
        # Test test suite creation
        suite = ComprehensiveTestSuite()
        log(f"✅ Test suite created with {len(suite.test_cases)} test cases")
        
        # List test cases
        log("")
        log("Test Cases:")
        for i, tc in enumerate(suite.test_cases, 1):
            log(f"  {i}. {tc.test_id}: {tc.name} ({tc.difficulty})")
        
    except Exception as e:
        log(f"❌ Error: {e}")
        import traceback
        log(traceback.format_exc())
    
    log("")
    log("=" * 70)
    log("TEST EXECUTION SUMMARY")
    log("=" * 70)
    log("")
    log("✅ Basic system check complete")
    log("")
    log("To run full tests:")
    log("1. Ensure AutoGen is installed: pip install pyautogen")
    log("2. Configure ELI API credentials in shared/config/config.yaml")
    log("3. Run: python training/comprehensive_test_suite.py")
    log("")
    log(f"Output saved to: test_run_output.txt")
    log(f"Log saved to: {log_file}")
    log("")
    log(f"Completed at: {datetime.now()}")
    log("=" * 70)
    
    output_file.close()

if __name__ == "__main__":
    main()




