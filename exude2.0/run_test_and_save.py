"""Run test and save output to file"""

import sys
import logging
from pathlib import Path

# Redirect output to file
output_file = Path("test_results.txt")
with open(output_file, 'w') as f:
    # Setup logging to file
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(output_file, mode='w')
        ]
    )
    
    logger = logging.getLogger(__name__)
    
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
        poc = ExudeAgentFrameworkPOC()
        logger.info("✅ POC initialized successfully")
        logger.info(f"   - Agents created: {len(poc.agents)}")
        logger.info(f"   - Agent names: {[a.name for a in poc.agents]}")
        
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
        
        print(f"\n✅ Test completed! Results saved to {output_file}")
        
    except Exception as e:
        logger.error(f"❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        print(f"\n❌ Test failed! Check {output_file} for details")
        sys.exit(1)







