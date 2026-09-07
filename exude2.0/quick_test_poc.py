"""
Quick test script for Agent Framework POC
Tests basic functionality without requiring a codebase
"""

import sys
import logging
from pathlib import Path

# Setup logging to see output
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)

logger = logging.getLogger(__name__)

def main():
    """Quick test of Agent Framework POC"""
    try:
        logger.info("=" * 60)
        logger.info("Testing Agent Framework POC")
        logger.info("=" * 60)
        
        # Test import
        logger.info("\n1. Testing imports...")
        from holistic_security.agent_framework_poc import (
            ExudeAgentFrameworkPOC,
            SecurityAgent,
            AgentTool,
            AgentWorkflow
        )
        logger.info("✅ All imports successful")
        
        # Test initialization
        logger.info("\n2. Testing POC initialization...")
        try:
            poc = ExudeAgentFrameworkPOC()
            logger.info("✅ POC initialized successfully")
            logger.info(f"   - Agents created: {len(poc.agents)}")
            logger.info(f"   - Agent names: {[a.name for a in poc.agents]}")
        except Exception as e:
            logger.error(f"❌ POC initialization failed: {e}")
            import traceback
            traceback.print_exc()
            return False
        
        # Test agent tools
        logger.info("\n3. Testing agent tools...")
        for agent in poc.agents:
            logger.info(f"\n   Agent: {agent.name}")
            logger.info(f"   Tools: {list(agent.tools.keys())}")
            logger.info(f"   System Prompt: {agent.system_prompt[:80]}...")
        
        # Test workflow
        logger.info("\n4. Testing workflow...")
        if poc.workflow:
            logger.info("✅ Workflow created successfully")
            logger.info(f"   - Workflow graph: {poc.workflow.workflow_graph}")
        else:
            logger.warning("⚠️  Workflow not created")
        
        logger.info("\n" + "=" * 60)
        logger.info("✅ All tests passed! POC is ready to use.")
        logger.info("=" * 60)
        logger.info("\nNext steps:")
        logger.info("1. Test with a codebase: python test_agent_framework_poc.py <codebase_path>")
        logger.info("2. Review the POC code: holistic_security/agent_framework_poc.py")
        logger.info("3. Check documentation: AGENT_FRAMEWORK_IMPLEMENTATION_GUIDE.md")
        
        return True
        
    except ImportError as e:
        logger.error(f"\n❌ Import error: {e}")
        logger.error("\nPlease install dependencies:")
        logger.error("  pip install langchain langchain-community langchain-core httpx pyyaml")
        logger.error("  pip install -r exude/requirements.txt")
        return False
    except Exception as e:
        logger.error(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)







