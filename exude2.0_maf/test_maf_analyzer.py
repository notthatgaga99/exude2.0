"""
Test script for Exude2.0 MAF Analyzer

Tests the Microsoft Agent Framework integration.
"""

import sys
import logging
from pathlib import Path

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "exude2.0"))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)


def test_maf_analyzer():
    """Test the MAF analyzer"""
    try:
        logger.info("=" * 70)
        logger.info("Testing Exude2.0 MAF Analyzer")
        logger.info("=" * 70)
        
        # Test import
        logger.info("\n1. Testing imports...")
        from exude_maf.agent_framework.analyzer import ExudeMAFAnalyzer
        from exude_maf.agent_framework.agents import (
            CodeSecurityAgent,
            ExploitabilityGraderAgent,
            DependencyResolverAgent,
            FusionAgent
        )
        from exude_maf.agent_framework.tools import (
            ASTParserTool,
            DataFlowAnalyzerTool,
            VulnerabilityDetectorTool
        )
        logger.info("✅ All imports successful")
        
        # Test initialization
        logger.info("\n2. Testing analyzer initialization...")
        analyzer = ExudeMAFAnalyzer()
        logger.info("✅ Analyzer initialized successfully")
        
        # Test agents
        logger.info("\n3. Testing agents...")
        logger.info(f"   - Code Security Agent: {analyzer.workflow.code_security_agent.name}")
        logger.info(f"   - Exploitability Grader Agent: {analyzer.workflow.exploitability_grader_agent.name}")
        logger.info(f"   - Dependency Resolver Agent: {analyzer.workflow.dependency_resolver_agent.name}")
        logger.info(f"   - Fusion Agent: {analyzer.workflow.fusion_agent.name}")
        logger.info("✅ All agents created")
        
        # Test workflow graph
        logger.info("\n4. Testing workflow graph...")
        logger.info(f"   - Workflow graph: {analyzer.workflow.workflow_graph}")
        logger.info("✅ Workflow graph created")
        
        # Test with a codebase (if available)
        test_codebase = None
        possible_paths = [
            "../exude2.0/exude",
            "../exude2.0/holistic_security",
            "../exude2.0/training"
        ]
        
        for path in possible_paths:
            if Path(path).exists():
                test_codebase = path
                break
        
        if test_codebase:
            logger.info(f"\n5. Testing with codebase: {test_codebase}")
            result = analyzer.analyze_codebase(test_codebase)
            logger.info(f"   - Status: {result['status']}")
            logger.info(f"   - Vulnerabilities found: {result['summary']['vulnerabilities_found']}")
            logger.info("✅ Analysis completed")
        else:
            logger.info("\n5. No test codebase found - skipping analysis test")
        
        logger.info("\n" + "=" * 70)
        logger.info("✅ All tests passed! Exude2.0 MAF is ready!")
        logger.info("=" * 70)
        
        return True
        
    except Exception as e:
        logger.error(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_maf_analyzer()
    sys.exit(0 if success else 1)






