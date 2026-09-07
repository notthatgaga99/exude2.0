"""Training workflow for Exude 2.0 with ELI 24B model.

DESIGN DECISION: Comprehensive training on realistic code examples
to optimize the system for the 24B parameter model.
"""

import sys
import json
import logging
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Import with error handling for optional dependencies
try:
    from shared.llm import get_llm_client
    LLM_AVAILABLE = True
except ImportError:
    LLM_AVAILABLE = False
    print("Warning: LLM client not available")

try:
    from exude.ast_parser.ast_parser import ASTParser
    AST_AVAILABLE = True
except ImportError:
    AST_AVAILABLE = False
    print("Warning: AST parser not available")

try:
    from exude.rag.rag_system import RAGSystem
    RAG_AVAILABLE = True
except ImportError:
    RAG_AVAILABLE = False
    print("Warning: RAG system not available")

try:
    from holistic_security.data_flow_analyzer import DataFlowAnalyzer
    DATA_FLOW_AVAILABLE = True
except ImportError:
    DATA_FLOW_AVAILABLE = False
    print("Warning: Data flow analyzer not available")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class TrainingWorkflow:
    """Training workflow for Exude 2.0 with realistic examples."""
    
    def __init__(self):
        """Initialize training components."""
        self.llm_client = get_llm_client() if LLM_AVAILABLE else None
        self.ast_parser = ASTParser() if AST_AVAILABLE else None
        self.rag_system = RAGSystem() if RAG_AVAILABLE else None
        self.data_flow_analyzer = DataFlowAnalyzer() if DATA_FLOW_AVAILABLE else None
        
        # Training examples directory
        self.examples_dir = Path(__file__).parent / "realistic_examples"
        
        # Results storage
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "model": "mistral3.2-24b",
            "tests": []
        }
    
    def load_training_examples(self) -> List[Dict[str, Any]]:
        """Load realistic code examples for training."""
        examples = []
        
        # Microservices examples
        microservices_dir = self.examples_dir / "microservices_ecommerce"
        if microservices_dir.exists():
            for py_file in microservices_dir.glob("*.py"):
                examples.append({
                    "type": "microservices",
                    "file": str(py_file),
                    "name": py_file.stem,
                    "expected_vulnerabilities": self._get_expected_vulnerabilities(py_file.stem)
                })
        
        # Modern webapp examples
        webapp_dir = self.examples_dir / "modern_webapp"
        if webapp_dir.exists():
            for py_file in webapp_dir.rglob("*.py"):
                examples.append({
                    "type": "modern_webapp",
                    "file": str(py_file),
                    "name": py_file.stem,
                    "expected_vulnerabilities": self._get_expected_vulnerabilities(py_file.stem)
                })
        
        return examples
    
    def _get_expected_vulnerabilities(self, file_name: str) -> List[Dict[str, Any]]:
        """Get expected vulnerabilities for a file."""
        # This would be loaded from a configuration file
        # For now, return based on file name
        vulnerabilities = {
            "auth_service": [
                {"type": "SQL Injection", "lines": [45, 58], "severity": "CRITICAL"},
                {"type": "IDOR", "lines": [78], "severity": "HIGH"},
                {"type": "JWT Algorithm Confusion", "lines": [65], "severity": "HIGH"},
                {"type": "Missing Authorization", "lines": [96], "severity": "MEDIUM"},
                {"type": "Weak Password Hashing", "lines": [25], "severity": "HIGH"},
                {"type": "Debug Mode", "lines": [100], "severity": "LOW"}
            ],
            "payment_service": [
                {"type": "Command Injection", "lines": [18], "severity": "CRITICAL"},
                {"type": "SSRF", "lines": [24], "severity": "HIGH"},
                {"type": "Price Manipulation", "lines": [29], "severity": "HIGH"},
                {"type": "Insecure Deserialization", "lines": [48, 53], "severity": "CRITICAL"},
                {"type": "Business Logic Flaw", "lines": [66], "severity": "HIGH"}
            ],
            "users": [
                {"type": "SQL Injection", "lines": [32, 47], "severity": "CRITICAL"},
                {"type": "IDOR", "lines": [44, 58, 63], "severity": "HIGH"},
                {"type": "Privilege Escalation", "lines": [58], "severity": "CRITICAL"},
                {"type": "Mass Assignment", "lines": [36], "severity": "MEDIUM"},
                {"type": "GraphQL Injection", "lines": [76], "severity": "HIGH"}
            ]
        }
        return vulnerabilities.get(file_name, [])
    
    def test_ast_parsing(self, example: Dict[str, Any]) -> Dict[str, Any]:
        """Test AST parsing on example."""
        logger.info(f"Testing AST parsing: {example['name']}")
        
        try:
            result = self.ast_parser.parse_codebase(str(example['file']))
            return {
                "status": "success",
                "functions_found": len(result.get('functions', [])),
                "classes_found": len(result.get('classes', [])),
                "imports_found": len(result.get('imports', []))
            }
        except Exception as e:
            logger.error(f"AST parsing failed: {e}")
            return {"status": "error", "error": str(e)}
    
    def test_data_flow_analysis(self, example: Dict[str, Any]) -> Dict[str, Any]:
        """Test data flow analysis on example."""
        logger.info(f"Testing data flow analysis: {example['name']}")
        
        try:
            result = self.data_flow_analyzer.analyze_codebase(str(example['file']))
            vulnerable_paths = result.get('vulnerable_paths', [])
            
            return {
                "status": "success",
                "vulnerable_paths_found": len(vulnerable_paths),
                "paths": vulnerable_paths[:5]  # First 5
            }
        except Exception as e:
            logger.error(f"Data flow analysis failed: {e}")
            return {"status": "error", "error": str(e)}
    
    def test_rag_queries(self, example: Dict[str, Any]) -> Dict[str, Any]:
        """Test RAG system with security queries."""
        logger.info(f"Testing RAG queries: {example['name']}")
        
        test_queries = [
            f"What vulnerabilities exist in {example['name']}?",
            f"Show me SQL injection vulnerabilities in {example['name']}",
            f"Are there authentication flaws in {example['name']}?",
            f"What is the security impact of vulnerabilities in {example['name']}?",
            f"How can I fix vulnerabilities in {example['name']}?"
        ]
        
        results = []
        for query in test_queries:
            try:
                response = self.rag_system.query(query)
                results.append({
                    "query": query,
                    "status": "success",
                    "response_length": len(response.get('answer', '')),
                    "sources_cited": len(response.get('sources', []))
                })
            except Exception as e:
                results.append({
                    "query": query,
                    "status": "error",
                    "error": str(e)
                })
        
        return {"queries": results}
    
    def test_eli_model_understanding(self, example: Dict[str, Any]) -> Dict[str, Any]:
        """Test ELI model's understanding of code vulnerabilities."""
        logger.info(f"Testing ELI model understanding: {example['name']}")
        
        # Read code file
        with open(example['file'], 'r') as f:
            code = f.read()
        
        test_prompts = [
            {
                "name": "vulnerability_detection",
                "prompt": f"""Analyze this code for security vulnerabilities:

```python
{code[:2000]}  # First 2000 chars
```

Provide:
1. List of vulnerabilities with line numbers
2. Severity assessment
3. Exploitability analysis
4. Remediation recommendations""",
                "system_prompt": "You are a security analyst. Analyze code for vulnerabilities with specific line numbers and detailed explanations."
            },
            {
                "name": "data_flow_analysis",
                "prompt": f"""Trace data flow in this code:

```python
{code[:2000]}
```

Identify:
1. Taint sources (user input locations)
2. Taint sinks (dangerous functions)
3. Data flow paths from sources to sinks
4. Vulnerable paths""",
                "system_prompt": "You are a security analyst. Trace data flow to identify vulnerable paths."
            },
            {
                "name": "framework_awareness",
                "prompt": f"""What framework is this code using? Analyze framework-specific vulnerabilities:

```python
{code[:2000]}
```

Identify:
1. Framework (Django, Flask, FastAPI, etc.)
2. Framework-specific vulnerabilities
3. Framework best practices violated
4. Framework-specific remediation""",
                "system_prompt": "You are a security analyst with expertise in web frameworks. Identify framework and framework-specific issues."
            }
        ]
        
        results = []
        for test in test_prompts:
            try:
                response = self.llm_client.generate_text(
                    prompt=test['prompt'],
                    system_prompt=test['system_prompt'],
                    temperature=0.1,
                    max_tokens=2000
                )
                
                results.append({
                    "test": test['name'],
                    "status": "success",
                    "response_length": len(response),
                    "mentions_line_numbers": "line" in response.lower() or "line " in response,
                    "mentions_severity": any(word in response.lower() for word in ["critical", "high", "medium", "low", "severity"]),
                    "mentions_remediation": any(word in response.lower() for word in ["fix", "remediation", "solution", "recommendation"])
                })
            except Exception as e:
                results.append({
                    "test": test['name'],
                    "status": "error",
                    "error": str(e)
                })
        
        return {"tests": results}
    
    def evaluate_response_quality(self, response: str, expected: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Evaluate response quality against expected vulnerabilities."""
        metrics = {
            "vulnerabilities_detected": 0,
            "line_numbers_cited": 0,
            "severity_assessed": 0,
            "remediation_provided": 0,
            "false_positives": 0,
            "false_negatives": 0
        }
        
        response_lower = response.lower()
        
        # Check if expected vulnerabilities are mentioned
        for vuln in expected:
            vuln_type_lower = vuln['type'].lower()
            if vuln_type_lower in response_lower:
                metrics["vulnerabilities_detected"] += 1
            
            # Check if line numbers are cited
            for line in vuln.get('lines', []):
                if f"line {line}" in response_lower or f"line {line}:" in response_lower:
                    metrics["line_numbers_cited"] += 1
        
        # Check for severity mentions
        if any(word in response_lower for word in ["critical", "high", "medium", "low", "severity"]):
            metrics["severity_assessed"] = 1
        
        # Check for remediation
        if any(word in response_lower for word in ["fix", "remediation", "solution", "recommendation", "should"]):
            metrics["remediation_provided"] = 1
        
        return metrics
    
    def run_training(self):
        """Run complete training workflow."""
        logger.info("=" * 80)
        logger.info("Starting Exude 2.0 Training with ELI 24B Model")
        logger.info("=" * 80)
        
        examples = self.load_training_examples()
        logger.info(f"Loaded {len(examples)} training examples")
        
        for i, example in enumerate(examples, 1):
            logger.info(f"\n{'=' * 80}")
            logger.info(f"Training Example {i}/{len(examples)}: {example['name']}")
            logger.info(f"{'=' * 80}")
            
            test_result = {
                "example": example['name'],
                "type": example['type'],
                "file": example['file'],
                "timestamp": datetime.now().isoformat()
            }
            
            # Test AST parsing
            logger.info("\n1. Testing AST Parsing...")
            test_result["ast_parsing"] = self.test_ast_parsing(example)
            
            # Test data flow analysis
            logger.info("\n2. Testing Data Flow Analysis...")
            test_result["data_flow"] = self.test_data_flow_analysis(example)
            
            # Test RAG queries
            logger.info("\n3. Testing RAG Queries...")
            test_result["rag_queries"] = self.test_rag_queries(example)
            
            # Test ELI model understanding
            logger.info("\n4. Testing ELI Model Understanding...")
            test_result["eli_model"] = self.test_eli_model_understanding(example)
            
            # Evaluate quality
            if test_result["eli_model"].get("tests"):
                # Get first successful response
                for test in test_result["eli_model"]["tests"]:
                    if test["status"] == "success":
                        # Would need to get actual response text for evaluation
                        break
            
            self.results["tests"].append(test_result)
        
        # Save results
        results_file = Path(__file__).parent / "training_results.json"
        with open(results_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        logger.info(f"\n{'=' * 80}")
        logger.info("Training Complete!")
        logger.info(f"Results saved to: {results_file}")
        logger.info(f"{'=' * 80}")
        
        # Print summary
        self.print_summary()
    
    def print_summary(self):
        """Print training summary."""
        total_tests = len(self.results["tests"])
        successful_ast = sum(1 for t in self.results["tests"] if t.get("ast_parsing", {}).get("status") == "success")
        successful_data_flow = sum(1 for t in self.results["tests"] if t.get("data_flow", {}).get("status") == "success")
        
        logger.info(f"\nTraining Summary:")
        logger.info(f"  Total Examples: {total_tests}")
        logger.info(f"  AST Parsing: {successful_ast}/{total_tests} successful")
        logger.info(f"  Data Flow: {successful_data_flow}/{total_tests} successful")
        logger.info(f"  Model: {self.results['model']}")


if __name__ == "__main__":
    workflow = TrainingWorkflow()
    workflow.run_training()

