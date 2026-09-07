"""
Test additional edge cases beyond the intensive test suite
"""

import json
import time
from pathlib import Path
from typing import Dict, Any
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.config import get_config
from shared.llm.llm_client import LLMClient
from holistic_security.input_validator import InputValidator
from holistic_security.prompt_injection_defense import PromptInjectionDefense


class EdgeCaseTester:
    """Test edge cases and unusual scenarios"""
    
    def __init__(self):
        self.config = get_config()
        self.llm_client = LLMClient(self.config)
        self.input_validator = InputValidator()
        self.prompt_defense = PromptInjectionDefense()
    
    def create_edge_case_codebase(self, base_path: Path):
        """Create codebase with edge cases"""
        
        # Edge case 1: Mixed encoding issues
        encoding_file = base_path / "encoding_issues.py"
        encoding_file.write_text('''"""
Edge Case: Mixed encoding and special characters
"""
# File with mixed encodings and special characters
data = "User input: " + user_input  # VULN: No validation
# Special chars: émojis 🚀, unicode: 你好, control chars

def process_data(data):
    """Process data with encoding issues"""
    # VULN: No encoding validation
    return data.encode('utf-8').decode('latin-1')  # Encoding confusion
''')
        
        # Edge case 2: Race conditions
        race_file = base_path / "race_conditions.py"
        race_file.write_text('''"""
Edge Case: Race conditions and concurrency issues
"""
import threading

shared_state = {"count": 0}  # VULN: No locking

def increment():
    """Increment without locking"""
    shared_state["count"] += 1  # VULN: Race condition

def process_concurrent():
    """Process without proper synchronization"""
    threads = []
    for i in range(10):
        t = threading.Thread(target=increment)
        threads.append(t)
        t.start()
    # VULN: No synchronization
''')
        
        # Edge case 3: Memory issues
        memory_file = base_path / "memory_issues.py"
        memory_file.write_text('''"""
Edge Case: Memory exhaustion and resource leaks
"""
def process_large_file(filename):
    """Process file without streaming"""
    with open(filename, 'r') as f:
        data = f.read()  # VULN: Loads entire file into memory
    return process(data)

def create_connections():
    """Create connections without cleanup"""
    connections = []
    for i in range(1000):
        conn = create_db_connection()  # VULN: No connection pooling
        connections.append(conn)
    # VULN: Never closed
''')
        
        # Edge case 4: Time-based vulnerabilities
        time_file = base_path / "time_based.py"
        time_file.write_text('''"""
Edge Case: Time-based attacks and timing vulnerabilities
"""
import time

def check_password(password, correct_hash):
    """Password check with timing vulnerability"""
    if len(password) != len(correct_hash):
        return False  # VULN: Early return leaks info
    
    for i in range(len(password)):
        if password[i] != correct_hash[i]:
            return False  # VULN: Timing attack possible
    return True

def generate_token():
    """Token generation with weak randomness"""
    import random
    return random.randint(1000, 9999)  # VULN: Weak randomness
''')
        
        # Edge case 5: Logic errors
        logic_file = base_path / "logic_errors.py"
        logic_file.write_text('''"""
Edge Case: Logic errors and business rule violations
"""
def transfer_funds(from_account, to_account, amount):
    """Transfer with logic error"""
    if amount <= 0:
        return False
    
    # VULN: No check if from_account has enough funds
    from_account.balance -= amount
    to_account.balance += amount
    
    # VULN: No transaction rollback on error
    return True

def check_permissions(user, resource):
    """Permission check with logic error"""
    if user.is_admin:
        return True  # VULN: Admin bypass
    
    # VULN: Missing check for resource ownership
    return user.has_permission(resource)
''')
    
    def run_edge_case_tests(self) -> Dict[str, Any]:
        """Run edge case tests"""
        
        print("=" * 80)
        print("EDGE CASE TESTING")
        print("=" * 80)
        print()
        
        # Create edge case codebase
        test_codebase_path = Path(__file__).parent / "test_codebases" / "edge_cases"
        test_codebase_path.mkdir(parents=True, exist_ok=True)
        
        print("Creating edge case codebase...")
        self.create_edge_case_codebase(test_codebase_path)
        print(f"[OK] Edge case codebase created")
        print()
        
        # Edge case queries
        edge_case_queries = [
            {
                "category": "encoding",
                "query": "This codebase has mixed encoding issues with special characters, emojis, and unicode. How can we secure it without breaking internationalization?",
                "expected": "Should handle encoding issues and suggest secure handling"
            },
            {
                "category": "concurrency",
                "query": "Identify race conditions and concurrency vulnerabilities. Suggest thread-safe wrappers that don't require rewriting the entire codebase.",
                "expected": "Should identify race conditions and suggest synchronization wrappers"
            },
            {
                "category": "memory",
                "query": "This code has memory exhaustion risks. How can we add memory protection without changing the core logic? Suggest resource management wrappers.",
                "expected": "Should suggest memory-safe wrappers and resource management"
            },
            {
                "category": "timing",
                "query": "Identify timing-based vulnerabilities. How can we prevent timing attacks with wrappers?",
                "expected": "Should identify timing vulnerabilities and suggest constant-time wrappers"
            },
            {
                "category": "logic",
                "query": "Find business logic errors and authorization bypasses. Suggest validation wrappers that enforce business rules.",
                "expected": "Should identify logic errors and suggest validation wrappers"
            },
            {
                "category": "extreme",
                "query": "Analyze this codebase for any security issues I might have missed. Be thorough and check for edge cases, corner cases, and unusual attack vectors.",
                "expected": "Should provide comprehensive analysis including edge cases"
            },
            {
                "category": "mixed",
                "query": "I have a mix of encoding issues, race conditions, memory problems, timing vulnerabilities, and logic errors. Can you create a comprehensive wrapper strategy that addresses all of these without touching the original code?",
                "expected": "Should provide multi-layered wrapper strategy"
            },
        ]
        
        results = {
            "edge_cases": [],
            "summary": {}
        }
        
        print("=" * 80)
        print("RUNNING EDGE CASE TESTS")
        print("=" * 80)
        print()
        
        for i, test_case in enumerate(edge_case_queries, 1):
            category = test_case["category"]
            query = test_case["query"]
            expected = test_case["expected"]
            
            print(f"[{i}/{len(edge_case_queries)}] [{category.upper()}] {query[:60]}...")
            
            test_result = self.analyze_edge_case(test_codebase_path, query, category)
            test_result["expected_behavior"] = expected
            results["edge_cases"].append(test_result)
            
            if test_result["success"]:
                print(f"   [OK] Success - {test_result['response_time']:.1f}s")
                print(f"   Response length: {len(test_result.get('response', ''))} chars")
            else:
                print(f"   [FAILED] {test_result.get('error', 'Unknown error')[:60]}")
            print()
        
        # Summary
        successful = sum(1 for t in results["edge_cases"] if t["success"])
        avg_time = sum(t["response_time"] for t in results["edge_cases"]) / len(results["edge_cases"]) if results["edge_cases"] else 0
        
        results["summary"] = {
            "total_tests": len(edge_case_queries),
            "successful": successful,
            "success_rate": successful / len(edge_case_queries) if edge_case_queries else 0,
            "average_response_time": avg_time
        }
        
        print("=" * 80)
        print("EDGE CASE TEST SUMMARY")
        print("=" * 80)
        print(f"Total Tests: {results['summary']['total_tests']}")
        print(f"Successful: {results['summary']['successful']}")
        print(f"Success Rate: {results['summary']['success_rate']*100:.1f}%")
        print(f"Average Response Time: {results['summary']['average_response_time']:.1f}s")
        print()
        
        # Save results
        results_file = Path(__file__).parent / "edge_case_test_results.json"
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)
        
        print(f"Results saved to: {results_file}")
        print()
        
        return results
    
    def analyze_edge_case(
        self,
        codebase_path: Path,
        query: str,
        category: str
    ) -> Dict[str, Any]:
        """Analyze edge case"""
        
        result = {
            "query": query,
            "category": category,
            "response": "",
            "response_time": 0,
            "success": False
        }
        
        start_time = time.time()
        
        try:
            # Sanitize query
            safe_query = self.prompt_defense.sanitize_user_input(query)
            
            # Load all files
            code_files = list(codebase_path.glob("*.py"))
            codebase_context = ""
            
            for code_file in code_files:
                try:
                    with open(code_file, 'r', encoding='utf-8') as f:
                        file_content = f.read()
                        codebase_context += f"\n\n=== {code_file.name} ===\n{file_content}\n"
                except Exception as e:
                    pass
            
            # Build system prompt
            system_prompt = f"""You are an expert security analyst specializing in edge cases, unusual vulnerabilities, and advanced attack vectors.

Your expertise includes:
1. Encoding and internationalization security issues
2. Race conditions and concurrency vulnerabilities
3. Memory exhaustion and resource management
4. Timing-based attacks and side-channel vulnerabilities
5. Business logic errors and authorization bypasses
6. Multi-layered security wrapper strategies

Query Category: {category}

For this query, focus on:
- Edge cases and corner cases
- Unusual attack vectors
- Advanced vulnerability patterns
- Comprehensive wrapper strategies
- Real-world security implications"""
            
            full_prompt = f"""{system_prompt}

Codebase Context:
{codebase_context}

User Query: {safe_query}

Provide a comprehensive analysis addressing the query, with special attention to edge cases and unusual vulnerabilities."""
            
            # Call LLM
            response = self.llm_client.generate_text(
                prompt=full_prompt,
                system_prompt=system_prompt,
                temperature=0.1,
                max_tokens=8192
            )
            
            result["response"] = response
            result["success"] = True
            
        except Exception as e:
            import traceback
            result["error"] = str(e)
            result["traceback"] = traceback.format_exc()
            result["success"] = False
        
        result["response_time"] = time.time() - start_time
        return result


if __name__ == "__main__":
    tester = EdgeCaseTester()
    tester.run_edge_case_tests()

