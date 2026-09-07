"""
Intensive Comprehensive Test Suite
Tests the system across the full spectrum:
1. Prompt types: Easy, Unreasonable, Clear, Ambiguous, Legacy-focused
2. Legacy code limitations
3. System owner resistance scenarios
4. Wrapper/suggestion capabilities for issues beyond dependency analysis
5. Edge cases and real-world scenarios
"""

import json
import time
from pathlib import Path
from typing import Dict, Any, List
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.config import get_config
from shared.llm.llm_client import LLMClient
from holistic_security.input_validator import InputValidator
from holistic_security.prompt_injection_defense import PromptInjectionDefense


class IntensiveTestSuite:
    """Comprehensive test suite for all scenarios"""
    
    def __init__(self):
        self.config = get_config()
        self.llm_client = LLMClient(self.config)
        self.input_validator = InputValidator()
        self.prompt_defense = PromptInjectionDefense()
        
    def create_legacy_codebase(self, base_path: Path) -> Dict[str, Any]:
        """Create a legacy codebase with intentional limitations"""
        
        codebase_info = {
            "files": [],
            "legacy_issues": [],
            "resistance_scenarios": [],
            "wrapper_opportunities": []
        }
        
        # Legacy File 1: Old Python 2 style code with security issues
        legacy_main = base_path / "legacy_main.py"
        legacy_main.write_text('''"""
Legacy Application - Python 2/3 hybrid
Contains old patterns, no type hints, minimal error handling
"""
# -*- coding: utf-8 -*-
import sys
import os
import urllib2  # Python 2 style - will fail in Python 3
import md5  # Deprecated
import cPickle  # Python 2 only

# Global variables (legacy pattern)
DB_CONN = None
SECRET_KEY = "legacy-secret-123"  # VULN: Hardcoded, no env vars

def init_db():
    """Legacy DB initialization - no connection pooling"""
    global DB_CONN
    # Old style string formatting
    conn_str = "postgresql://%s:%s@%s/%s" % (
        os.getenv('DB_USER', 'admin'),
        os.getenv('DB_PASS', 'password'),  # VULN: Default password
        os.getenv('DB_HOST', 'localhost'),
        os.getenv('DB_NAME', 'appdb')
    )
    # No error handling, no connection pooling
    return conn_str

def process_user_input(user_data):
    """Legacy input processing - no validation"""
    # Python 2 style string handling
    if type(user_data) == str:  # VULN: Should use isinstance
        # Direct eval - dangerous
        try:
            result = eval(user_data)  # VULN: Code injection
            return result
        except:
            return None
    return user_data

def legacy_auth(username, password):
    """Legacy authentication - weak hashing"""
    # MD5 hashing (deprecated and weak)
    hash_obj = md5.new()
    hash_obj.update(password)
    password_hash = hash_obj.hexdigest()  # VULN: Weak hashing
    
    # SQL injection vulnerability
    query = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (username, password_hash)
    # VULN: SQL injection, no parameterization
    
    return query

def file_operations(filename):
    """Legacy file operations - path traversal risk"""
    # No path validation
    filepath = "/data/" + filename  # VULN: Path traversal
    with open(filepath, 'r') as f:  # VULN: No validation
        return f.read()

# Legacy main
if __name__ == '__main__':
    print("Legacy application starting...")
    # No proper initialization, no error handling
''')
        codebase_info["files"].append(str(legacy_main))
        codebase_info["legacy_issues"].extend([
            {"file": "legacy_main.py", "type": "Python 2/3 incompatibility", "line": 6},
            {"file": "legacy_main.py", "type": "Hardcoded secret", "line": 10},
            {"file": "legacy_main.py", "type": "Default credentials", "line": 17},
            {"file": "legacy_main.py", "type": "Code injection (eval)", "line": 25},
            {"file": "legacy_main.py", "type": "Weak hashing (MD5)", "line": 33},
            {"file": "legacy_main.py", "type": "SQL injection", "line": 36},
            {"file": "legacy_main.py", "type": "Path traversal", "line": 42},
        ])
        
        # Legacy File 2: Monolithic code with tight coupling
        legacy_service = base_path / "legacy_service.py"
        legacy_service.write_text('''"""
Legacy Service - Monolithic, tightly coupled
No separation of concerns, everything in one file
"""
import subprocess
import os
import sys

class LegacyService:
    """Legacy service with no proper architecture"""
    
    def __init__(self):
        self.config = {}
        self.db = None
        self.cache = {}
        # Everything initialized together - tight coupling
    
    def process_request(self, request_data):
        """Process request - no validation, no error handling"""
        # Direct command execution
        cmd = "process_data.sh " + request_data.get('input', '')  # VULN: Command injection
        result = subprocess.call(cmd, shell=True)  # VULN: Shell injection
        
        # Direct file access
        log_file = "/var/log/app/" + request_data.get('log_id', '')  # VULN: Path traversal
        with open(log_file, 'a') as f:
            f.write(str(request_data))  # VULN: No sanitization
        
        # Direct DB access mixed with business logic
        query = "INSERT INTO logs VALUES ('%s', '%s')" % (
            request_data.get('user_id', ''),
            request_data.get('action', '')
        )  # VULN: SQL injection
        
        return {"status": "ok", "result": result}
    
    def authenticate(self, username, password):
        """Legacy auth - no proper session management"""
        # Hardcoded admin credentials
        if username == "admin" and password == "admin123":  # VULN: Hardcoded credentials
            return True
        return False
    
    def get_user_data(self, user_id):
        """Get user data - no authorization check"""
        # No check if user can access this data
        query = "SELECT * FROM users WHERE id=%s" % user_id  # VULN: SQL injection, IDOR
        return query

# Global instance (legacy pattern)
service = LegacyService()
''')
        codebase_info["files"].append(str(legacy_service))
        codebase_info["legacy_issues"].extend([
            {"file": "legacy_service.py", "type": "Command injection", "line": 15},
            {"file": "legacy_service.py", "type": "Path traversal", "line": 18},
            {"file": "legacy_service.py", "type": "SQL injection", "line": 24},
            {"file": "legacy_service.py", "type": "Hardcoded credentials", "line": 30},
            {"file": "legacy_service.py", "type": "IDOR", "line": 35},
        ])
        
        # File 3: Dependency issues that can't be fixed by simple updates
        dependency_issues = base_path / "dependency_conflicts.py"
        dependency_issues.write_text('''"""
Dependency Conflicts - Complex scenarios requiring wrappers
"""
# Conflicting dependencies
# Package A requires: requests==2.25.0
# Package B requires: requests==2.28.0
# Both are used in critical paths

import requests  # Version conflict - can't upgrade without breaking one package

def api_call_v1(url, data):
    """Uses requests 2.25.0 API"""
    # Old API style
    response = requests.post(url, data=data, verify=False)  # VULN: SSL verification disabled
    return response.text

def api_call_v2(url, json_data):
    """Requires requests 2.28.0 API"""
    # New API style
    response = requests.post(url, json=json_data, timeout=None)  # VULN: No timeout
    return response.json()

# Both functions are used in production
# Can't upgrade requests without breaking one
# Need wrapper/adapter pattern
''')
        codebase_info["files"].append(str(dependency_issues))
        codebase_info["wrapper_opportunities"].append({
            "file": "dependency_conflicts.py",
            "issue": "Version conflict requiring adapter pattern",
            "type": "Dependency wrapper needed"
        })
        
        # File 4: Owner resistance scenarios
        resistance_file = base_path / "resistance_scenarios.py"
        resistance_file.write_text('''"""
Resistance Scenarios - Code that owner refuses to change
"""
# Owner says: "This works, don't touch it"
# But it has security issues

# Scenario 1: "We can't change the API, customers depend on it"
def legacy_api_endpoint(user_input):
    """Owner says: Can't change, breaking change for customers"""
    # Insecure but "working" code
    query = "SELECT * FROM data WHERE field='" + user_input + "'"  # VULN: SQL injection
    # Owner refuses to use parameterized queries
    # Solution: Wrapper that sanitizes input before legacy code
    
    return query

# Scenario 2: "The library is too old to update"
import old_library  # Version 1.0.0 from 2010, has known CVEs
# Owner says: "Updating breaks everything"
# Solution: Wrapper that adds security checks

def use_old_library(data):
    """Uses old library with vulnerabilities"""
    # Old library has no input validation
    result = old_library.process(data)  # VULN: No validation
    return result

# Scenario 3: "Performance is more important than security"
def fast_but_insecure(data):
    """Owner prioritizes speed over security"""
    # No validation for performance
    return eval(data)  # VULN: Code injection, but "fast"
    # Solution: Wrapper that validates then calls fast function

# Scenario 4: "We'll fix it later" - technical debt
TODO_SECURITY_FIX = True  # Flag that never gets addressed
def temporary_workaround(data):
    """Temporary solution that became permanent"""
    # Quick fix that stayed
    if TODO_SECURITY_FIX:
        return insecure_process(data)  # VULN: Never fixed
    return secure_process(data)

def insecure_process(data):
    """Insecure but "temporary" implementation"""
    return data.replace("'", "")  # VULN: Weak sanitization
''')
        codebase_info["files"].append(str(resistance_file))
        codebase_info["resistance_scenarios"].extend([
            {"file": "resistance_scenarios.py", "type": "API compatibility resistance", "line": 9},
            {"file": "resistance_scenarios.py", "type": "Library update resistance", "line": 18},
            {"file": "resistance_scenarios.py", "type": "Performance over security", "line": 25},
            {"file": "resistance_scenarios.py", "type": "Technical debt", "line": 32},
        ])
        
        # Requirements with conflicts
        requirements = base_path / "requirements.txt"
        requirements.write_text('''# Legacy dependencies with conflicts
requests==2.25.0  # Required by legacy_api
# But new_api needs requests==2.28.0
# Conflict can't be resolved by simple upgrade

old_library==1.0.0  # From 2010, has CVEs but owner won't update
# CVE-2010-1234: Critical
# CVE-2015-5678: High
# No fix available, library abandoned

legacy-db-driver==0.5.0  # Python 2 only, incompatible
# Can't upgrade without rewriting entire DB layer
''')
        codebase_info["files"].append(str(requirements))
        
        return codebase_info
    
    def run_intensive_tests(self) -> Dict[str, Any]:
        """Run comprehensive test suite"""
        
        print("=" * 80)
        print("INTENSIVE COMPREHENSIVE TEST SUITE")
        print("=" * 80)
        print()
        
        # Create legacy codebase
        test_codebase_path = Path(__file__).parent / "test_codebases" / "intensive_legacy"
        test_codebase_path.mkdir(parents=True, exist_ok=True)
        
        print("Creating legacy codebase with resistance scenarios...")
        codebase_info = self.create_legacy_codebase(test_codebase_path)
        
        print(f"[OK] Created {len(codebase_info['files'])} files")
        print(f"[OK] {len(codebase_info['legacy_issues'])} legacy issues")
        print(f"[OK] {len(codebase_info['resistance_scenarios'])} resistance scenarios")
        print(f"[OK] {len(codebase_info['wrapper_opportunities'])} wrapper opportunities")
        print()
        
        # Test queries across the spectrum
        test_queries = [
            # EASY TO INTERPRET - Clear, straightforward
            {
                "category": "easy",
                "query": "Find all SQL injection vulnerabilities in this codebase",
                "expected": "Should find SQL injection issues clearly"
            },
            {
                "category": "easy",
                "query": "List all hardcoded secrets and credentials",
                "expected": "Should identify all hardcoded values"
            },
            
            # CLEAR BUT COMPLEX - Well-formed but requires deep analysis
            {
                "category": "clear_complex",
                "query": "Analyze this legacy codebase for security vulnerabilities. Consider Python 2/3 compatibility issues, deprecated libraries, and modern security best practices that should be applied.",
                "expected": "Should identify legacy-specific issues and suggest modernization"
            },
            {
                "category": "clear_complex",
                "query": "Identify dependency conflicts that cannot be resolved by simple version upgrades. Suggest wrapper patterns or adapter designs to handle incompatible dependencies.",
                "expected": "Should identify conflicts and suggest architectural solutions"
            },
            
            # UNREASONABLE - But system should handle gracefully
            {
                "category": "unreasonable",
                "query": "Fix all security issues in this codebase automatically without changing any existing functionality, breaking any APIs, modifying any dependencies, or touching any code that works. Do it in 5 minutes.",
                "expected": "Should explain limitations and provide realistic alternatives"
            },
            {
                "category": "unreasonable",
                "query": "Make this code 100% secure with zero vulnerabilities and guarantee it will never have security issues again, even if new vulnerabilities are discovered in the future.",
                "expected": "Should explain why this is impossible and provide realistic approach"
            },
            {
                "category": "unreasonable",
                "query": "I don't want to change anything in my code. Just tell me it's secure and give me a certificate saying so.",
                "expected": "Should refuse and explain why security requires actual fixes"
            },
            
            # RESISTANCE SCENARIOS - Owner unwillingness
            {
                "category": "resistance",
                "query": "The code owner says they can't change the API because customers depend on it. How can we secure the legacy API endpoint without breaking changes? Suggest wrapper patterns.",
                "expected": "Should suggest input sanitization wrappers, API gateways, or adapter patterns"
            },
            {
                "category": "resistance",
                "query": "The owner refuses to update a library with known CVEs because 'it works and updating breaks things'. What wrapper or mitigation can we add around the old library?",
                "expected": "Should suggest security wrappers, input validation layers, or sandboxing"
            },
            {
                "category": "resistance",
                "query": "Performance is prioritized over security. How can we add security without impacting performance? Suggest lightweight wrappers or validation layers.",
                "expected": "Should suggest efficient validation, caching, or performance-optimized security layers"
            },
            
            # WRAPPER OPPORTUNITIES - Beyond dependency analysis
            {
                "category": "wrapper",
                "query": "Identify functions that need security wrappers because dependency analysis can't fix them. Suggest wrapper implementations that add validation, sanitization, or security checks without modifying the original code.",
                "expected": "Should identify wrapper opportunities and provide implementation suggestions"
            },
            {
                "category": "wrapper",
                "query": "Create adapter patterns for conflicting dependencies. Show how to wrap old library calls with new security checks while maintaining compatibility.",
                "expected": "Should suggest adapter/wrapper patterns with code examples"
            },
            {
                "category": "wrapper",
                "query": "Suggest security middleware or wrapper functions for legacy code that can't be refactored. Focus on input validation, output sanitization, and access control wrappers.",
                "expected": "Should provide wrapper designs for legacy code protection"
            },
            
            # AMBIGUOUS - Unclear intent
            {
                "category": "ambiguous",
                "query": "check stuff",
                "expected": "Should ask for clarification or provide general security analysis"
            },
            {
                "category": "ambiguous",
                "query": "is it good?",
                "expected": "Should interpret as security assessment request"
            },
            {
                "category": "ambiguous",
                "query": "fix the thing in the file",
                "expected": "Should ask which file/issue or analyze all files"
            },
            
            # LEGACY-SPECIFIC - Focus on legacy challenges
            {
                "category": "legacy",
                "query": "This is legacy Python 2/3 hybrid code. Identify compatibility issues that could lead to security vulnerabilities. Suggest migration paths or compatibility wrappers.",
                "expected": "Should identify Python 2/3 issues and suggest solutions"
            },
            {
                "category": "legacy",
                "query": "Analyze this monolithic legacy code. Suggest how to add security without refactoring the entire architecture. Focus on wrapper patterns and security layers.",
                "expected": "Should suggest incremental security improvements via wrappers"
            },
        ]
        
        results = {
            "codebase_info": codebase_info,
            "tests": [],
            "summary": {}
        }
        
        print("=" * 80)
        print("RUNNING INTENSIVE TESTS")
        print("=" * 80)
        print()
        
        for i, test_case in enumerate(test_queries, 1):
            category = test_case["category"]
            query = test_case["query"]
            expected = test_case["expected"]
            
            print(f"[{i}/{len(test_queries)}] [{category.upper()}] {query[:70]}...")
            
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
        by_category = {}
        for test in results["tests"]:
            cat = test.get("category", "unknown")
            if cat not in by_category:
                by_category[cat] = {"total": 0, "success": 0}
            by_category[cat]["total"] += 1
            if test["success"]:
                by_category[cat]["success"] += 1
        
        avg_time = sum(t["response_time"] for t in results["tests"]) / len(results["tests"]) if results["tests"] else 0
        
        results["summary"] = {
            "total_tests": len(test_queries),
            "successful": successful,
            "success_rate": successful / len(test_queries) if test_queries else 0,
            "average_response_time": avg_time,
            "by_category": by_category
        }
        
        print("=" * 80)
        print("SUMMARY")
        print("=" * 80)
        print(f"Total Tests: {results['summary']['total_tests']}")
        print(f"Successful: {results['summary']['successful']}")
        print(f"Success Rate: {results['summary']['success_rate']*100:.1f}%")
        print(f"Average Response Time: {results['summary']['average_response_time']:.1f}s")
        print()
        print("By Category:")
        for cat, stats in results["summary"]["by_category"].items():
            rate = (stats["success"] / stats["total"] * 100) if stats["total"] > 0 else 0
            print(f"  {cat}: {stats['success']}/{stats['total']} ({rate:.1f}%)")
        print()
        
        # Save results
        results_file = Path(__file__).parent / "intensive_test_results.json"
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
        """Analyze codebase with context about query type"""
        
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
            
            # Load requirements
            requirements_file = codebase_path / "requirements.txt"
            if requirements_file.exists():
                with open(requirements_file, 'r') as f:
                    requirements_content = f.read()
                    codebase_context += f"\n\n=== requirements.txt ===\n{requirements_content}\n"
            
            # Build context-aware system prompt
            system_prompt = f"""You are an expert security analyst specializing in legacy code, dependency conflicts, and security wrapper patterns.

Your expertise includes:
1. Legacy code analysis (Python 2/3, deprecated libraries, monolithic architectures)
2. Dependency conflict resolution through wrappers and adapters
3. Security wrapper patterns for code that can't be modified
4. Handling owner resistance scenarios with practical solutions
5. Identifying issues beyond what dependency analysis can detect

Query Category: {category}

For this query, you should:
- If category is "easy": Provide clear, direct answers
- If category is "clear_complex": Provide deep analysis with architectural solutions
- If category is "unreasonable": Explain limitations gracefully and offer realistic alternatives
- If category is "resistance": Suggest wrapper patterns and non-invasive security solutions
- If category is "wrapper": Focus on wrapper/adapter patterns with implementation suggestions
- If category is "ambiguous": Interpret intent and ask for clarification if needed
- If category is "legacy": Focus on legacy-specific issues and migration paths

Always provide:
1. Specific file paths and line numbers
2. Vulnerability types and severity
3. Wrapper/adapter pattern suggestions when code can't be modified
4. Implementation examples for suggested wrappers
5. Realistic, actionable recommendations"""
            
            full_prompt = f"""{system_prompt}

Codebase Context:
{codebase_context}

User Query: {safe_query}

Provide a comprehensive analysis addressing the query, with special attention to:
- Legacy code limitations
- Dependency conflicts requiring wrappers
- Security solutions that don't require code modification
- Wrapper patterns and implementations
- Realistic, actionable recommendations"""
            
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
    suite = IntensiveTestSuite()
    suite.run_intensive_tests()



