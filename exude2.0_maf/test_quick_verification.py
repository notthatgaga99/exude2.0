"""
Quick Verification Test - Fast check that system is ready

This is a lightweight test that verifies core functionality without
running full analysis.
"""

import sys
import logging
from pathlib import Path

# Add paths
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "exude2.0"))

logging.basicConfig(level=logging.WARNING)  # Reduce noise
logger = logging.getLogger(__name__)


def quick_verify():
    """Quick verification of system readiness"""
    print("="*70)
    print("Exude2.0 MAF - Quick Verification")
    print("="*70)
    print()
    
    checks = []
    
    # Check 1: Config
    print("1. Checking configuration...")
    try:
        from shared.config import get_config
        config = get_config()
        checks.append(("Config", True))
        print("   ✅ Config loaded")
    except Exception as e:
        checks.append(("Config", False))
        print(f"   ❌ Config failed: {e}")
        return False
    
    # Check 2: Databases
    print("2. Checking databases...")
    try:
        from shared.graph_db import get_neo4j_client
        from shared.vector_db import get_milvus_client
        
        neo4j = get_neo4j_client(config)
        checks.append(("Neo4j", True))
        print("   ✅ Neo4j connected")
        neo4j.close()
    except Exception as e:
        checks.append(("Neo4j", False))
        print(f"   ❌ Neo4j failed: {e}")
        return False
    
    try:
        milvus = get_milvus_client(config)
        checks.append(("Milvus", True))
        print("   ✅ Milvus connected")
    except Exception as e:
        checks.append(("Milvus", False))
        print(f"   ❌ Milvus failed: {e}")
        return False
    
    # Check 3: LLM
    print("3. Checking LLM client...")
    try:
        from shared.llm import get_llm_client
        llm = get_llm_client(config)
        checks.append(("LLM", True))
        print("   ✅ LLM client ready")
    except Exception as e:
        checks.append(("LLM", False))
        print(f"   ❌ LLM failed: {e}")
        return False
    
    # Check 4: Agent Tools
    print("4. Checking agent tools...")
    try:
        from exude_maf.agent_framework.tools import ASTParserTool
        tool = ASTParserTool()
        checks.append(("Agent Tools", True))
        print("   ✅ Agent tools ready")
    except Exception as e:
        checks.append(("Agent Tools", False))
        print(f"   ❌ Agent tools failed: {e}")
        return False
    
    # Check 5: Analyzer
    print("5. Checking analyzer...")
    try:
        from exude_maf.agent_framework.analyzer import ExudeMAFAnalyzer
        analyzer = ExudeMAFAnalyzer()
        checks.append(("Analyzer", True))
        print("   ✅ Analyzer ready")
    except Exception as e:
        checks.append(("Analyzer", False))
        print(f"   ❌ Analyzer failed: {e}")
        return False
    
    # Summary
    print()
    print("="*70)
    print("Verification Summary")
    print("="*70)
    
    all_passed = True
    for name, passed in checks:
        status = "✅" if passed else "❌"
        print(f"{status} {name}")
        if not passed:
            all_passed = False
    
    print()
    if all_passed:
        print("✅ ALL CHECKS PASSED - System is ready!")
        return True
    else:
        print("❌ SOME CHECKS FAILED - Please fix issues above")
        return False


if __name__ == "__main__":
    success = quick_verify()
    sys.exit(0 if success else 1)





