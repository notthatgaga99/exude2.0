"""Test script to verify all dependencies are installed"""

import sys
from pathlib import Path

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))

results = []

def test_import(name, module_path):
    """Test if a module can be imported"""
    try:
        if '.' in module_path:
            parts = module_path.split('.')
            mod = __import__(module_path, fromlist=[parts[-1]])
        else:
            mod = __import__(module_path)
        results.append(f"✅ {name}: OK")
        return True
    except ImportError as e:
        results.append(f"❌ {name}: MISSING - {e}")
        return False
    except Exception as e:
        results.append(f"⚠️  {name}: ERROR - {e}")
        return False

print("Testing dependencies for Agent Framework POC...")
print("=" * 60)

# Test standard library
test_import("logging", "logging")
test_import("typing", "typing")
test_import("pathlib", "pathlib")

# Test core dependencies
test_import("yaml", "yaml")
test_import("httpx", "httpx")
test_import("langchain_community", "langchain_community")
test_import("langchain_core", "langchain_core")

# Test Exude2.0 components
test_import("shared.config", "shared.config")
test_import("shared.llm.llm_client", "shared.llm.llm_client")
test_import("exude.ast_parser.ast_parser", "exude.ast_parser.ast_parser")
test_import("holistic_security.data_flow_analyzer", "holistic_security.data_flow_analyzer")
test_import("holistic_security.exploitability_grader", "holistic_security.exploitability_grader")
test_import("exude.dependency_resolver.dependency_resolver", "exude.dependency_resolver.dependency_resolver")

# Test POC itself
try:
    from holistic_security.agent_framework_poc import ExudeAgentFrameworkPOC
    results.append("✅ Agent Framework POC: OK")
except Exception as e:
    results.append(f"❌ Agent Framework POC: ERROR - {e}")

print("\n".join(results))
print("=" * 60)

# Count results
passed = sum(1 for r in results if r.startswith("✅"))
failed = sum(1 for r in results if r.startswith("❌"))
warnings = sum(1 for r in results if r.startswith("⚠️"))

print(f"\nSummary: {passed} passed, {failed} failed, {warnings} warnings")

if failed == 0:
    print("\n✅ All dependencies are installed!")
    sys.exit(0)
else:
    print("\n❌ Some dependencies are missing. Please install them.")
    sys.exit(1)







