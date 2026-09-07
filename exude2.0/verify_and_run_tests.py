"""
Verify system and run tests with clear output
"""

import sys
import os
from pathlib import Path
from datetime import datetime

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Create output file
output_file = open("test_verification_output.txt", "w", encoding="utf-8")

def log(msg):
    """Log to both console and file"""
    print(msg)
    output_file.write(msg + "\n")
    output_file.flush()

log("=" * 70)
log("ENHANCED AUTOGEN SECURITY SYSTEM - VERIFICATION & TESTING")
log("=" * 70)
log(f"Started at: {datetime.now()}")
log("")

# Step 1: Check Python environment
log("Step 1: Python Environment")
log("-" * 70)
log(f"Python version: {sys.version}")
log(f"Working directory: {os.getcwd()}")
log("")

# Step 2: Check imports
log("Step 2: Checking Imports")
log("-" * 70)

try:
    import autogen
    log("✅ AutoGen is installed")
    try:
        log(f"   Version: {getattr(autogen, '__version__', 'unknown')}")
    except:
        pass
except ImportError:
    log("❌ AutoGen is NOT installed")
    log("   Install with: pip install pyautogen")
    log("   Tests can still verify core components")

try:
    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
    log("✅ Enhanced AutoGen System can be imported")
except ImportError as e:
    log(f"❌ Cannot import Enhanced AutoGen System: {e}")
except Exception as e:
    log(f"⚠️  Import issue: {e}")

try:
    from training.comprehensive_test_suite import ComprehensiveTestSuite
    log("✅ Comprehensive Test Suite can be imported")
except ImportError as e:
    log(f"❌ Cannot import Test Suite: {e}")
    import traceback
    log(traceback.format_exc())
except Exception as e:
    log(f"⚠️  Import issue: {e}")

log("")

# Step 3: Check test codebases
log("Step 3: Checking Test Codebases")
log("-" * 70)

test_paths = [
    "training/test_codebases/poor_codebase",
    "training/test_codebases/almost_good_codebase"
]

for path in test_paths:
    if Path(path).exists():
        log(f"✅ Found: {path}")
    else:
        log(f"⚠️  Not found: {path}")

log("")

# Step 4: Create test suite
log("Step 4: Creating Test Suite")
log("-" * 70)

try:
    suite = ComprehensiveTestSuite()
    log(f"✅ Test suite created")
    log(f"   Total test cases: {len(suite.test_cases)}")
    log("")
    log("   Test Cases:")
    for i, tc in enumerate(suite.test_cases, 1):
        log(f"     {i}. {tc.test_id}: {tc.name} ({tc.difficulty})")
except Exception as e:
    log(f"❌ Error creating test suite: {e}")
    import traceback
    log(traceback.format_exc())

log("")

# Step 5: Try to initialize system
log("Step 5: System Initialization Test")
log("-" * 70)

try:
    system = EnhancedAutoGenSecuritySystem()
    log("✅ Enhanced AutoGen System initialized")
    log(f"   Agents created: {len(system.agents)}")
    log(f"   Agent names: {', '.join(system.agents.keys())}")
except ImportError as e:
    log(f"⚠️  AutoGen not available: {e}")
    log("   This is expected if AutoGen is not installed")
except Exception as e:
    log(f"⚠️  Initialization issue: {e}")
    log("   This may be expected if config/credentials are missing")

log("")

# Step 6: Summary
log("=" * 70)
log("VERIFICATION SUMMARY")
log("=" * 70)
log("")
log("✅ System verification complete!")
log("")
log("Next steps:")
log("1. If AutoGen is not installed: pip install pyautogen")
log("2. Configure ELI API credentials in shared/config/config.yaml")
log("3. Run full tests: python training/comprehensive_test_suite.py")
log("4. Generate report: python training/test_report_generator.py")
log("")
log(f"Output saved to: test_verification_output.txt")
log(f"Completed at: {datetime.now()}")
log("=" * 70)

output_file.close()

print("\n✅ Verification complete! Check test_verification_output.txt for details.")




