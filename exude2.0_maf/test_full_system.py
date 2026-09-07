"""
Comprehensive Test Suite for Exude2.0 MAF

Tests all components, workflows, and ensures the system works properly.
"""

import sys
import logging
from pathlib import Path
from typing import Dict, Any

# Add paths
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "exude2.0"))

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class SystemTester:
    """Comprehensive system tester for Exude2.0 MAF"""
    
    def __init__(self):
        self.results = {
            "passed": [],
            "failed": [],
            "warnings": []
        }
        self.test_count = 0
        self.pass_count = 0
        self.fail_count = 0
    
    def test(self, name: str, func, *args, **kwargs):
        """Run a test and record results"""
        self.test_count += 1
        print(f"\n{'='*70}")
        print(f"Test {self.test_count}: {name}")
        print(f"{'='*70}")
        
        try:
            result = func(*args, **kwargs)
            if result:
                self.pass_count += 1
                self.results["passed"].append(name)
                print(f"✅ PASSED: {name}")
                return True
            else:
                self.fail_count += 1
                self.results["failed"].append(name)
                print(f"❌ FAILED: {name}")
                return False
        except Exception as e:
            self.fail_count += 1
            self.results["failed"].append(f"{name} - Error: {str(e)}")
            print(f"❌ FAILED: {name} - {str(e)}")
            logger.exception(f"Test failed: {name}")
            return False
    
    def test_config_loading(self):
        """Test 1: Configuration loading"""
        try:
            from shared.config import get_config
            config = get_config()
            
            # Verify sections
            assert config.get_section("llm") is not None, "LLM config missing"
            assert config.get_section("vector_db") is not None, "Vector DB config missing"
            assert config.get_section("graph_db") is not None, "Graph DB config missing"
            
            # Verify values
            llm_config = config.get_section("llm")
            assert llm_config.get("provider") == "eli", "LLM provider should be 'eli'"
            
            print(f"   ✅ Config loaded successfully")
            print(f"   ✅ LLM Provider: {llm_config.get('provider')}")
            print(f"   ✅ Model: {llm_config.get('model')}")
            return True
        except Exception as e:
            print(f"   ❌ Config loading failed: {e}")
            return False
    
    def test_database_connections(self):
        """Test 2: Database connections"""
        try:
            from shared.config import get_config
            from shared.graph_db import get_neo4j_client
            from shared.vector_db import get_milvus_client
            
            config = get_config()
            
            # Test Neo4j
            try:
                neo4j = get_neo4j_client(config)
                print(f"   ✅ Neo4j connected: {neo4j.uri}")
                neo4j.close()
            except Exception as e:
                print(f"   ❌ Neo4j connection failed: {e}")
                raise
            
            # Test Milvus
            try:
                milvus = get_milvus_client(config)
                print(f"   ✅ Milvus connected: {milvus.host}:{milvus.port}")
            except Exception as e:
                print(f"   ❌ Milvus connection failed: {e}")
                raise
            
            return True
        except Exception as e:
            print(f"   ❌ Database connections failed: {e}")
            return False
    
    def test_llm_client(self):
        """Test 3: LLM client"""
        try:
            from shared.config import get_config
            from shared.llm import get_llm_client
            
            config = get_config()
            llm = get_llm_client(config)
            
            print(f"   ✅ LLM client created")
            print(f"   ✅ Provider: {llm.provider}")
            print(f"   ✅ Model: {llm.model_name}")
            
            # Test a simple generation
            response = llm.generate_text(
                prompt="Say 'test' and nothing else.",
                max_tokens=10,
                temperature=0.1
            )
            
            assert response is not None, "LLM response is None"
            assert len(response) > 0, "LLM response is empty"
            
            print(f"   ✅ LLM test generation successful")
            print(f"   ✅ Response: {response[:50]}...")
            return True
        except Exception as e:
            print(f"   ❌ LLM client test failed: {e}")
            return False
    
    def test_agent_tools(self):
        """Test 4: Agent tools initialization"""
        try:
            from exude_maf.agent_framework.tools import (
                ASTParserTool,
                DataFlowAnalyzerTool,
                VulnerabilityDetectorTool,
                ExploitabilityGraderTool,
                DependencyResolverTool
            )
            
            # Initialize tools (will fail if databases not available)
            tools = []
            tool_names = []
            
            try:
                ast_tool = ASTParserTool()
                tools.append(ast_tool)
                tool_names.append("ASTParserTool")
                print(f"   ✅ ASTParserTool initialized")
            except Exception as e:
                print(f"   ❌ ASTParserTool failed: {e}")
                raise
            
            try:
                dataflow_tool = DataFlowAnalyzerTool()
                tools.append(dataflow_tool)
                tool_names.append("DataFlowAnalyzerTool")
                print(f"   ✅ DataFlowAnalyzerTool initialized")
            except Exception as e:
                print(f"   ❌ DataFlowAnalyzerTool failed: {e}")
                raise
            
            try:
                vuln_tool = VulnerabilityDetectorTool()
                tools.append(vuln_tool)
                tool_names.append("VulnerabilityDetectorTool")
                print(f"   ✅ VulnerabilityDetectorTool initialized")
            except Exception as e:
                print(f"   ❌ VulnerabilityDetectorTool failed: {e}")
                raise
            
            try:
                grader_tool = ExploitabilityGraderTool()
                tools.append(grader_tool)
                tool_names.append("ExploitabilityGraderTool")
                print(f"   ✅ ExploitabilityGraderTool initialized")
            except Exception as e:
                print(f"   ❌ ExploitabilityGraderTool failed: {e}")
                raise
            
            try:
                dep_tool = DependencyResolverTool()
                tools.append(dep_tool)
                tool_names.append("DependencyResolverTool")
                print(f"   ✅ DependencyResolverTool initialized")
            except Exception as e:
                print(f"   ❌ DependencyResolverTool failed: {e}")
                raise
            
            print(f"   ✅ All {len(tools)} agent tools initialized successfully")
            return True
        except Exception as e:
            print(f"   ❌ Agent tools test failed: {e}")
            return False
    
    def test_agents(self):
        """Test 5: Agent initialization"""
        try:
            from exude_maf.agent_framework.agents import (
                CodeSecurityAgent,
                ExploitabilityGraderAgent,
                DependencyResolverAgent,
                FusionAgent
            )
            
            agents = []
            
            try:
                code_agent = CodeSecurityAgent()
                agents.append(("CodeSecurityAgent", code_agent))
                print(f"   ✅ CodeSecurityAgent initialized")
            except Exception as e:
                print(f"   ❌ CodeSecurityAgent failed: {e}")
                raise
            
            try:
                grader_agent = ExploitabilityGraderAgent()
                agents.append(("ExploitabilityGraderAgent", grader_agent))
                print(f"   ✅ ExploitabilityGraderAgent initialized")
            except Exception as e:
                print(f"   ❌ ExploitabilityGraderAgent failed: {e}")
                raise
            
            try:
                dep_agent = DependencyResolverAgent()
                agents.append(("DependencyResolverAgent", dep_agent))
                print(f"   ✅ DependencyResolverAgent initialized")
            except Exception as e:
                print(f"   ❌ DependencyResolverAgent failed: {e}")
                raise
            
            try:
                fusion_agent = FusionAgent()
                agents.append(("FusionAgent", fusion_agent))
                print(f"   ✅ FusionAgent initialized")
            except Exception as e:
                print(f"   ❌ FusionAgent failed: {e}")
                raise
            
            print(f"   ✅ All {len(agents)} agents initialized successfully")
            return True
        except Exception as e:
            print(f"   ❌ Agents test failed: {e}")
            return False
    
    def test_workflow(self):
        """Test 6: Workflow initialization"""
        try:
            from exude_maf.agent_framework.workflow import ExudeMAFWorkflow
            
            workflow = ExudeMAFWorkflow()
            
            assert workflow.code_security_agent is not None, "Code security agent missing"
            assert workflow.exploitability_grader_agent is not None, "Exploitability grader agent missing"
            assert workflow.dependency_resolver_agent is not None, "Dependency resolver agent missing"
            assert workflow.fusion_agent is not None, "Fusion agent missing"
            
            print(f"   ✅ Workflow initialized")
            print(f"   ✅ All agents present in workflow")
            return True
        except Exception as e:
            print(f"   ❌ Workflow test failed: {e}")
            return False
    
    def test_analyzer(self):
        """Test 7: Main analyzer initialization"""
        try:
            from exude_maf.agent_framework.analyzer import ExudeMAFAnalyzer
            
            analyzer = ExudeMAFAnalyzer()
            
            assert analyzer.config is not None, "Config missing"
            assert analyzer.workflow is not None, "Workflow missing"
            
            print(f"   ✅ Analyzer initialized")
            print(f"   ✅ Workflow present")
            return True
        except Exception as e:
            print(f"   ❌ Analyzer test failed: {e}")
            return False
    
    def test_codebase_analysis(self):
        """Test 8: Codebase analysis (if test codebase available)"""
        try:
            from exude_maf.agent_framework.analyzer import ExudeMAFAnalyzer
            
            # Check if exude2.0/exude directory exists as test codebase
            test_codebase = Path(__file__).parent.parent / "exude2.0" / "exude"
            
            if not test_codebase.exists():
                print(f"   ⚠️  Test codebase not found: {test_codebase}")
                print(f"   ⚠️  Skipping codebase analysis test")
                self.results["warnings"].append("Codebase analysis test skipped - no test codebase")
                return True  # Not a failure, just skip
            
            analyzer = ExudeMAFAnalyzer()
            
            print(f"   ✅ Starting codebase analysis...")
            print(f"   ✅ Test codebase: {test_codebase}")
            
            # Run analysis (this may take time)
            result = analyzer.analyze_codebase(
                codebase_path=str(test_codebase),
                codebase_id="test_codebase"
            )
            
            assert result is not None, "Analysis result is None"
            assert "codebase_id" in result, "Result missing codebase_id"
            assert result["codebase_id"] == "test_codebase", "Wrong codebase_id"
            
            print(f"   ✅ Codebase analysis completed")
            print(f"   ✅ Result keys: {list(result.keys())}")
            return True
        except Exception as e:
            print(f"   ❌ Codebase analysis test failed: {e}")
            logger.exception("Codebase analysis failed")
            return False
    
    def run_all_tests(self):
        """Run all tests"""
        print("\n" + "="*70)
        print("Exude2.0 MAF - Comprehensive System Test")
        print("="*70)
        print("\nRunning comprehensive test suite...")
        
        # Run all tests
        self.test("Configuration Loading", self.test_config_loading)
        self.test("Database Connections", self.test_database_connections)
        self.test("LLM Client", self.test_llm_client)
        self.test("Agent Tools", self.test_agent_tools)
        self.test("Agents", self.test_agents)
        self.test("Workflow", self.test_workflow)
        self.test("Analyzer", self.test_analyzer)
        self.test("Codebase Analysis", self.test_codebase_analysis)
        
        # Print summary
        print("\n" + "="*70)
        print("Test Summary")
        print("="*70)
        print(f"Total Tests: {self.test_count}")
        print(f"✅ Passed: {self.pass_count}")
        print(f"❌ Failed: {self.fail_count}")
        print(f"⚠️  Warnings: {len(self.results['warnings'])}")
        
        if self.results["passed"]:
            print(f"\n✅ Passed Tests:")
            for test in self.results["passed"]:
                print(f"   ✅ {test}")
        
        if self.results["failed"]:
            print(f"\n❌ Failed Tests:")
            for test in self.results["failed"]:
                print(f"   ❌ {test}")
        
        if self.results["warnings"]:
            print(f"\n⚠️  Warnings:")
            for warning in self.results["warnings"]:
                print(f"   ⚠️  {warning}")
        
        print("\n" + "="*70)
        
        if self.fail_count == 0:
            print("✅ ALL TESTS PASSED - System is ready!")
            return True
        else:
            print("❌ SOME TESTS FAILED - Please check errors above")
            return False


def main():
    """Main test runner"""
    tester = SystemTester()
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()





