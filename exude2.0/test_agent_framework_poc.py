"""
Test script for Agent Framework POC

This tests the agent framework integration with your existing Exude2.0 system.
"""

import logging
import sys
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)

def test_agent_framework_poc():
    """Test the Agent Framework POC"""
    try:
        from holistic_security.agent_framework_poc import ExudeAgentFrameworkPOC
        
        logger.info("=" * 60)
        logger.info("Testing Exude2.0 Agent Framework POC")
        logger.info("=" * 60)
        
        # Initialize POC
        logger.info("\n1. Initializing Agent Framework POC...")
        poc = ExudeAgentFrameworkPOC()
        logger.info("✅ POC initialized successfully")
        logger.info(f"   - Agents created: {len(poc.agents)}")
        logger.info(f"   - Agent names: {[a.name for a in poc.agents]}")
        
        # Test with a sample codebase (if available)
        test_codebase = None
        
        # Try to find a test codebase
        possible_paths = [
            "./training/test_codebases",
            "./exude",
            "./holistic_security"
        ]
        
        for path in possible_paths:
            if Path(path).exists():
                test_codebase = path
                break
        
        if not test_codebase:
            logger.warning("\n⚠️  No test codebase found. Creating minimal test...")
            # Test agent creation and tool availability
            logger.info("\n2. Testing agent tools...")
            for agent in poc.agents:
                logger.info(f"\n   Agent: {agent.name}")
                logger.info(f"   Tools: {list(agent.tools.keys())}")
                logger.info(f"   System Prompt: {agent.system_prompt[:100]}...")
            
            logger.info("\n✅ Agent Framework POC is ready!")
            logger.info("\nTo test with a real codebase, run:")
            logger.info("   python test_agent_framework_poc.py <path_to_codebase>")
            return True
        
        # Test with actual codebase
        logger.info(f"\n2. Testing with codebase: {test_codebase}")
        result = poc.analyze_codebase(test_codebase)
        
        logger.info("\n3. Results:")
        logger.info(f"   Status: {result['status']}")
        logger.info(f"   Agents Used: {result['summary']['agents_used']}")
        logger.info(f"   Vulnerabilities Found: {result['summary']['vulnerabilities_found']}")
        
        logger.info("\n✅ Agent Framework POC test completed successfully!")
        return True
        
    except ImportError as e:
        logger.error(f"\n❌ Import error: {e}")
        logger.error("Make sure all dependencies are installed:")
        logger.error("  pip install -r exude/requirements.txt")
        return False
    except Exception as e:
        logger.error(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    # Get codebase path from command line if provided
    codebase_path = sys.argv[1] if len(sys.argv) > 1 else None
    
    if codebase_path:
        # Test with specific codebase
        from holistic_security.agent_framework_poc import ExudeAgentFrameworkPOC
        poc = ExudeAgentFrameworkPOC()
        result = poc.analyze_codebase(codebase_path)
        print(f"\n✅ Analysis complete!")
        print(f"   Status: {result['status']}")
        print(f"   Summary: {result['summary']}")
    else:
        # Run standard test
        success = test_agent_framework_poc()
        sys.exit(0 if success else 1)







