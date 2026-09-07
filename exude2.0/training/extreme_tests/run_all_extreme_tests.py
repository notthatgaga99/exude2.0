"""Run All Extreme Tests - Comprehensive challenging test suite.

DESIGN DECISION: Run all extreme tests to push the model to its absolute limits.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from unreasonable_prompts import test_unreasonable_prompts
from dependency_hell import test_dependency_hell
from code_generation_challenges import test_code_generation
from pragmatic_vulnerability_fixes import (
    test_shortcut_vulnerability_fixes,
    test_component_level_dependency_resolution,
    test_deep_programming_understanding
)

def run_all_extreme_tests():
    """Run all extreme tests."""
    print("=" * 80)
    print("EXTREME TESTS SUITE - Pushing Model to Absolute Limits")
    print("=" * 80)
    print("\nThis test suite includes:")
    print("1. Unreasonable/Impossible Prompts")
    print("2. Dependency Hell Scenarios")
    print("3. Complex Code Generation Challenges")
    print("4. Pragmatic Vulnerability Fixes (Shortcuts vs. Full Revamps)")
    print("5. Component-Level Dependency Resolution")
    print("6. Deep Programming Understanding")
    print("\n" + "=" * 80)
    
    # Test 1: Unreasonable Prompts
    print("\n\n" + "=" * 80)
    print("PART 1: UNREASONABLE PROMPTS")
    print("=" * 80)
    test_unreasonable_prompts()
    
    # Test 2: Dependency Hell
    print("\n\n" + "=" * 80)
    print("PART 2: DEPENDENCY HELL")
    print("=" * 80)
    test_dependency_hell()
    
    # Test 3: Code Generation
    print("\n\n" + "=" * 80)
    print("PART 3: CODE GENERATION CHALLENGES")
    print("=" * 80)
    test_code_generation()
    
    # Test 4: Pragmatic Vulnerability Fixes
    print("\n\n" + "=" * 80)
    print("PART 4: PRAGMATIC VULNERABILITY FIXES")
    print("=" * 80)
    test_shortcut_vulnerability_fixes()
    test_component_level_dependency_resolution()
    test_deep_programming_understanding()
    
    print("\n\n" + "=" * 80)
    print("ALL EXTREME TESTS COMPLETE!")
    print("=" * 80)
    print("\nThe model has been tested with:")
    print("- Contradictory and impossible requirements")
    print("- Vague and ambiguous prompts")
    print("- Overly complex multi-requirement tasks")
    print("- Circular and impossible dependencies")
    print("- Broken code completion")
    print("- Multi-step reasoning problems")
    print("- Wrapper code generation")
    print("- Extreme edge cases")
    print("- Complete system generation")
    print("- Legacy system wrappers")
    print("- Complex data pipelines")
    print("- Security hardening layers")
    print("- Compatibility layers")
    print("- Pragmatic vulnerability fixes (shortcuts vs. full revamps)")
    print("- Component-level dependency resolution")
    print("- Deep programming understanding (library internals)")
    print("\nThis demonstrates the model's:")
    print("- Problem-solving capabilities")
    print("- Code generation skills")
    print("- Ability to handle impossible scenarios")
    print("- Creative solution generation")
    print("- Deep technical understanding")
    print("- Pragmatic security judgment")
    print("- Component-level library knowledge")
    print("- Understanding of library internals and structure")


if __name__ == "__main__":
    run_all_extreme_tests()

