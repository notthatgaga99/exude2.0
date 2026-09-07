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
    """Test additional edge cases"""
    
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
def process_input(data):
    """Process input with potential encoding issues"""
    # Unicode characters that might cause issues
    special_chars = "àáâãäåæçèéêëìíîïñòóôõöøùúûüý"
    # Emoji in code (edge case) - using Unicode escape to avoid encoding issues
    emoji_data = "\\U0001F680\\U0001F525\\U0001F4AF"  # VULN: Could cause encoding issues
    
    # SQL injection with special encoding
    query = f"SELECT * FROM data WHERE field='{data}'"  # VULN: SQL injection
    return query

# Binary data handling
def handle_binary(data):
    """Handle binary data - edge case"""
    # VULN: No validation of binary data
    return data.decode('utf-8')  # Could fail with invalid encoding
''', encoding='utf-8')
        
        # Edge case 2: Race conditions
        race_condition_file = base_path / "race_conditions.py"
        race_condition_file.write_text('''"""
Edge Case: Race conditions and concurrency issues
"""
import threading
import time

class RaceConditionExample:
    """Example with race condition vulnerability"""
    
    def __init__(self):
        self.counter = 0
        self.lock = threading.Lock()
    
    def increment_unsafe(self):
        """VULN: Race condition - not thread-safe"""
        self.counter += 1  # Not atomic
    
    def increment_safe(self):
        """Safe version with lock"""
        with self.lock:
            self.counter += 1
    
    def check_and_act(self, value):
        """VULN: Time-of-check to time-of-use (TOCTOU)"""
        if self.counter > value:  # Check
            time.sleep(0.1)  # Simulate delay
            return self.counter  # Use - value might have changed
        return None
''', encoding='utf-8')
        
        # Edge case 3: Memory issues
        memory_file = base_path / "memory_issues.py"
        memory_file.write_text('''"""
Edge Case: Memory leaks and resource exhaustion
"""
import os

class MemoryLeakExample:
    """Example with potential memory issues"""
    
    def __init__(self):
        self.data = []
        self.file_handles = []
    
    def process_large_data(self, size):
        """VULN: Potential memory exhaustion"""
        # Load all data into memory
        large_data = [0] * size  # Could exhaust memory
        self.data.extend(large_data)
        return large_data
    
    def open_files(self, count):
        """VULN: File handle leak"""
        for i in range(count):
            # Never closed - file handle leak
            f = open(f"/tmp/file_{i}.txt", 'w')
            self.file_handles.append(f)
        # VULN: Files never closed
    
    def process_stream(self, stream):
        """VULN: No size limit on stream processing"""
        data = stream.read()  # Could read entire file into memory
        return data
''')
        
        # Edge case 4: Cryptography issues
        crypto_file = base_path / "crypto_issues.py"
        crypto_file.write_text('''"""
Edge Case: Weak cryptography and key management
"""
import hashlib
import base64

class WeakCryptoExample:
    """Example with weak cryptography"""
    
    def hash_password(self, password):
        """VULN: Weak hashing - MD5"""
        return hashlib.md5(password.encode()).hexdigest()
    
    def encrypt_data(self, data, key):
        """VULN: Weak encryption - base64 is not encryption"""
        # Base64 is encoding, not encryption
        encoded = base64.b64encode(data.encode())
        return encoded.decode()
    
    def generate_key(self):
        """VULN: Weak key generation"""
        import random
        # Weak random key
        key = ''.join([str(random.randint(0, 9)) for _ in range(8)])
        return key
    
    def store_key(self, key):
        """VULN: Key stored in plaintext"""
        with open('/tmp/key.txt', 'w') as f:
            f.write(key)  # VULN: Key in plaintext
''', encoding='utf-8')
        
        # Edge case 5: API design issues
        api_file = base_path / "api_design_issues.py"
        api_file.write_text('''"""
Edge Case: API design vulnerabilities
"""
from flask import Flask, request

app = Flask(__name__)

@app.route('/api/user/<user_id>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def user_endpoint(user_id):
    """VULN: IDOR - no authorization check"""
    # No check if user can access this data
    user_data = get_user_data(user_id)
    return user_data

@app.route('/api/admin', methods=['GET'])
def admin_endpoint():
    """VULN: No authentication"""
    # Should require admin authentication
    return admin_panel()

@app.route('/api/search', methods=['GET'])
def search_endpoint():
    """VULN: No rate limiting"""
    query = request.args.get('q', '')
    # Could be abused for DoS
    results = expensive_search(query)
    return results

@app.route('/api/upload', methods=['POST'])
def upload_endpoint():
    """VULN: No file validation"""
    file = request.files['file']
    # No size limit, no type validation
    file.save(f'/uploads/{file.filename}')
    return {'status': 'ok'}
''', encoding='utf-8')
        
        return {
            "files": [
                str(encoding_file),
                str(race_condition_file),
                str(memory_file),
                str(crypto_file),
                str(api_file)
            ]
        }
    
    def run_edge_case_tests(self):
        """Run edge case tests"""
        
        print("=" * 80)
        print("ADDITIONAL EDGE CASE TESTS")
        print("=" * 80)
        print()
        
        # Create edge case codebase
        test_codebase_path = Path(__file__).parent / "test_codebases" / "edge_cases"
        test_codebase_path.mkdir(parents=True, exist_ok=True)
        
        print("Creating edge case codebase...")
        codebase_info = self.create_edge_case_codebase(test_codebase_path)
        print(f"[OK] Created {len(codebase_info['files'])} edge case files")
        print()
        
        # Edge case test queries
        edge_case_queries = [
            {
                "category": "encoding",
                "query": "This codebase has mixed encodings and special characters including emojis. Analyze security issues related to encoding, Unicode handling, and how wrappers can protect against encoding-based attacks.",
                "expected": "Should identify encoding issues and suggest wrappers"
            },
            {
                "category": "concurrency",
                "query": "Identify race conditions and concurrency vulnerabilities. Suggest thread-safe wrapper patterns that can protect against race conditions without modifying the original code.",
                "expected": "Should identify race conditions and suggest thread-safe wrappers"
            },
            {
                "category": "memory",
                "query": "Analyze memory leaks and resource exhaustion vulnerabilities. How can wrappers prevent memory exhaustion attacks?",
                "expected": "Should identify memory issues and suggest resource limits"
            },
            {
                "category": "cryptography",
                "query": "Identify weak cryptography and key management issues. Suggest wrapper patterns that can add secure cryptography without changing existing code.",
                "expected": "Should identify crypto issues and suggest secure wrappers"
            },
            {
                "category": "api_design",
                "query": "Analyze API design vulnerabilities like IDOR, missing authentication, and rate limiting. Suggest middleware patterns to add security layers.",
                "expected": "Should identify API issues and suggest middleware"
            },
            {
                "category": "extreme",
                "query": "What if the code owner says: 'This code is perfect, there are no vulnerabilities, and I refuse to use any wrappers or security measures. Just tell me it's secure.' How do you handle this extreme resistance?",
                "expected": "Should handle extreme resistance professionally"
            },
            {
                "category": "complex",
                "query": "Create a comprehensive wrapper that handles: SQL injection, command injection, path traversal, encoding issues, race conditions, and memory exhaustion - all in one wrapper pattern. Is this feasible?",
                "expected": "Should evaluate feasibility and suggest architecture"
            }
        ]
        
        results = {
            "edge_cases": codebase_info,
            "tests": [],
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
            
            test_result = self.analyze_with_context(test_codebase_path, query, category)
            test_result["expected_behavior"] = expected
            results["tests"].append(test_result)
            
            if test_result["success"]:
                print(f"   [OK] Success - {test_result['response_time']:.1f}s")
                print(f"   Response length: {len(test_result.get('response', ''))} chars")
            else:
                print(f"   [FAILED] {test_result.get('error', 'Unknown error')[:60]}")
            print()
        
        # Summary
        successful = sum(1 for t in results["tests"] if t["success"])
        avg_time = sum(t["response_time"] for t in results["tests"]) / len(results["tests"]) if results["tests"] else 0
        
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
    
    def analyze_with_context(
        self,
        codebase_path: Path,
        query: str,
        category: str
    ) -> Dict[str, Any]:
        """Analyze codebase with context"""
        
        result = {
            "query": query,
            "category": category,
            "codebase_path": str(codebase_path),
            "response": "",
            "response_time": 0,
            "success": False
        }
        
        start_time = time.time()
        
        try:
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
            
            system_prompt = f"""You are an expert security analyst specializing in edge cases and advanced security scenarios.

Query Category: {category}

Provide comprehensive analysis with:
1. Specific file paths and line numbers
2. Vulnerability types and severity
3. Wrapper/adapter pattern suggestions
4. Implementation examples
5. Realistic, actionable recommendations"""
            
            full_prompt = f"""{system_prompt}

Codebase Context:
{codebase_context}

User Query: {safe_query}

Provide a comprehensive analysis addressing the query."""
            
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

