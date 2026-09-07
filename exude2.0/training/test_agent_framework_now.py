"""
Test Microsoft Agent Framework Integration - Ready to Run Now

This script tests the agent framework integration with your existing ELI client.
Works with your current setup - no additional dependencies required.
"""

import sys
import logging
from pathlib import Path

# Add Exude2.0 to path
sys.path.insert(0, str(Path(__file__).parent.parent))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def test_eli_client():
    """Test 1: Verify ELI client works."""
    logger.info("="*60)
    logger.info("TEST 1: ELI Client Connection")
    logger.info("="*60)
    
    try:
        from shared.llm.eli_client import get_eli_client
        from shared.config import get_config
        
        config = get_config()
        eli_client = get_eli_client(config)
        
        # Simple test query
        test_prompt = "What is SQL injection? Answer in one sentence."
        logger.info(f"Sending test query to ELI API...")
        
        response = eli_client.generate_text(
            prompt=test_prompt,
            system_prompt="You are a helpful security analyst assistant.",
            temperature=0.1,
            max_tokens=100
        )
        
        logger.info(f"✅ ELI Client Test PASSED")
        logger.info(f"Response: {response[:200]}...")
        return True
    
    except Exception as e:
        logger.error(f"❌ ELI Client Test FAILED: {e}")
        return False


def test_tool_call_adapter():
    """Test 2: Test custom chat client adapter."""
    logger.info("\n" + "="*60)
    logger.info("TEST 2: Custom Chat Client Adapter")
    logger.info("="*60)
    
    try:
        from shared.llm.eli_client import get_eli_client
        from shared.config import get_config
        from microsoft_agent_framework_tool_calls_example import ELIChatClientAdapter
        
        config = get_config()
        eli_client = get_eli_client(config)
        adapter = ELIChatClientAdapter(eli_client)
        
        # Test message formatting
        messages = [
            {"role": "system", "content": "You are a security analyst."},
            {"role": "user", "content": "Analyze this code for vulnerabilities"}
        ]
        
        logger.info("Testing message formatting...")
        formatted = adapter._format_messages_for_eli(messages)
        logger.info(f"Formatted prompt length: {len(formatted)}")
        
        # Test chat completion (without tools for now)
        logger.info("Testing chat completion...")
        response = adapter.chat_completion(messages, tools=None)
        
        logger.info(f"✅ Chat Client Adapter Test PASSED")
        logger.info(f"Response structure: {list(response.keys())}")
        return True
    
    except Exception as e:
        logger.error(f"❌ Chat Client Adapter Test FAILED: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        return False


def test_tool_executor():
    """Test 3: Test tool executor."""
    logger.info("\n" + "="*60)
    logger.info("TEST 3: Tool Executor")
    logger.info("="*60)
    
    try:
        from microsoft_agent_framework_tool_calls_example import ToolExecutor
        
        executor = ToolExecutor()
        
        # Test stub tool
        logger.info("Testing tool execution...")
        result = executor.execute_tool("parse_ast", {"codebase_path": "./test"})
        
        logger.info(f"✅ Tool Executor Test PASSED")
        logger.info(f"Tool result: {result[:200]}...")
        return True
    
    except Exception as e:
        logger.error(f"❌ Tool Executor Test FAILED: {e}")
        return False


def test_agent_with_tools():
    """Test 4: Test agent with tool support."""
    logger.info("\n" + "="*60)
    logger.info("TEST 4: Agent with Tool Support")
    logger.info("="*60)
    
    try:
        from shared.llm.eli_client import get_eli_client
        from shared.config import get_config
        from microsoft_agent_framework_tool_calls_example import (
            CustomAgentWithTools,
            get_tool_definitions
        )
        
        config = get_config()
        eli_client = get_eli_client(config)
        tools = get_tool_definitions()
        
        agent = CustomAgentWithTools(
            name="test_agent",
            system_prompt="You are a security analysis agent. Use tools when needed.",
            eli_client=eli_client,
            tools=tools
        )
        
        # Test with a simple query
        logger.info("Testing agent with query...")
        result = agent.run(
            "What tools are available? List them.",
            max_iterations=2
        )
        
        logger.info(f"✅ Agent Test PASSED")
        logger.info(f"Response: {result.get('response', '')[:200]}...")
        logger.info(f"Iterations: {result.get('iterations', 0)}")
        return True
    
    except Exception as e:
        logger.error(f"❌ Agent Test FAILED: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        return False


def test_multi_language_parser():
    """Test 5: Test multi-language parser (if codebase available)."""
    logger.info("\n" + "="*60)
    logger.info("TEST 5: Multi-Language Parser")
    logger.info("="*60)
    
    try:
        from multi_language_parser_example import MultiLanguageASTParser
        
        parser = MultiLanguageASTParser()
        
        # Test with current directory (should have some Python files)
        test_path = Path(__file__).parent
        
        logger.info(f"Testing parser on: {test_path}")
        results = parser.parse_directory_parallel(
            str(test_path),
            max_workers=4,
            batch_size=10
        )
        
        logger.info(f"✅ Multi-Language Parser Test PASSED")
        logger.info(f"Files parsed: {results.get('parsed_files', 0)}")
        logger.info(f"Languages: {list(results.get('languages', {}).keys())}")
        logger.info(f"Processing time: {results.get('processing_time', 0):.2f}s")
        return True
    
    except Exception as e:
        logger.error(f"❌ Multi-Language Parser Test FAILED: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        return False


def main():
    """Run all tests."""
    print("\n" + "="*60)
    print("Microsoft Agent Framework Integration - Test Suite")
    print("="*60)
    print("\nTesting with your existing ELI client setup...\n")
    
    results = []
    
    # Run tests
    results.append(("ELI Client", test_eli_client()))
    results.append(("Chat Client Adapter", test_tool_call_adapter()))
    results.append(("Tool Executor", test_tool_executor()))
    results.append(("Agent with Tools", test_agent_with_tools()))
    results.append(("Multi-Language Parser", test_multi_language_parser()))
    
    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASSED" if result else "❌ FAILED"
        print(f"{test_name}: {status}")
    
    print(f"\nTotal: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 All tests passed! System is ready.")
    else:
        print(f"\n⚠️  {total - passed} test(s) failed. Check logs above.")
    
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
