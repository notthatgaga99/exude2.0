"""
Comprehensive Test Suite for Full Software Stack
Tests:
1. RAG System Integration
2. Input Validation & Sanitization
3. Codebase Context Retrieval
4. Agent Functionality (if available)
5. Actual Vulnerability Analysis
"""

import sys
import json
import time
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List, Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Output files
RESULTS_FILE = Path(__file__).parent / "full_stack_test_results.json"
LOG_FILE = Path(__file__).parent / "full_stack_test_log.txt"


def log(msg: str):
    """Write to both console and file"""
    print(msg)
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()


class FullStackTester:
    """Comprehensive tester for full software stack"""
    
    def __init__(self):
        self.config = None
        self.rag_system = None
        self.input_validator = None
        self.prompt_injection_defense = None
        self.llm_client = None
        self.test_codebase_path = Path(__file__).parent / "test_codebases" / "comprehensive_vulnerabilities"
        self.results = {
            'start_time': datetime.now().isoformat(),
            'tests': [],
            'summary': {}
        }
    
    def initialize_components(self) -> bool:
        """Initialize all components"""
        log("=" * 80)
        log("INITIALIZING FULL SOFTWARE STACK")
        log("=" * 80)
        log("")
        
        try:
            # 1. Load configuration
            log("[1/6] Loading configuration...")
            from shared.config import get_config
            self.config = get_config()
            log("✅ Configuration loaded")
            log("")
            
            # 2. Initialize input validation
            log("[2/6] Initializing input validation...")
            try:
                from holistic_security.input_validator import InputValidator
                from holistic_security.prompt_injection_defense import PromptInjectionDefense
                self.input_validator = InputValidator()
                self.prompt_injection_defense = PromptInjectionDefense()
                log("✅ Input validation initialized")
            except Exception as e:
                log(f"⚠️  Input validation not available: {e}")
                log("   Continuing without input validation (not recommended for production)")
            log("")
            
            # 3. Initialize LLM client
            log("[3/6] Initializing LLM client...")
            from shared.llm import get_llm_client
            self.llm_client = get_llm_client(self.config)
            log(f"✅ LLM client initialized: {self.llm_client.__class__.__name__}")
            log("")
            
            # 4. Initialize RAG system
            log("[4/6] Initializing RAG system...")
            try:
                from exude.rag.rag_system import RAGSystem
                self.rag_system = RAGSystem(config=self.config)
                log("✅ RAG system initialized")
            except Exception as e:
                log(f"⚠️  RAG system initialization failed: {e}")
                log("   Will test with direct LLM calls (limited functionality)")
                self.rag_system = None
            log("")
            
            # 5. Verify test codebase exists
            log("[5/6] Verifying test codebase...")
            if self.test_codebase_path.exists():
                codebase_files = list(self.test_codebase_path.glob("*.py"))
                log(f"✅ Test codebase found: {len(codebase_files)} Python files")
                for f in codebase_files[:3]:
                    log(f"   - {f.name}")
            else:
                log(f"⚠️  Test codebase not found at: {self.test_codebase_path}")
            log("")
            
            # 6. Test LLM connection
            log("[6/6] Testing LLM connection...")
            try:
                if hasattr(self.llm_client, 'list_models'):
                    models = self.llm_client.list_models()
                    log(f"✅ LLM connection works: {len(models)} models available")
                else:
                    # Test with a simple query
                    test_response = self.llm_client.generate_text("test", max_tokens=10)
                    log(f"✅ LLM connection works: Response length {len(test_response)}")
            except Exception as e:
                log(f"❌ LLM connection failed: {e}")
                return False
            log("")
            
            log("=" * 80)
            log("INITIALIZATION COMPLETE")
            log("=" * 80)
            log("")
            
            return True
            
        except Exception as e:
            log(f"❌ Initialization failed: {e}")
            import traceback
            log(traceback.format_exc())
            return False
    
    def validate_and_sanitize_query(self, query: str) -> Dict[str, Any]:
        """Validate and sanitize query with security checks"""
        result = {
            'original': query,
            'sanitized': query,
            'blocked': False,
            'warnings': [],
            'validation_passed': True
        }
        
        if not self.input_validator:
            result['warnings'].append("Input validator not available")
            return result
        
        try:
            # Step 1: Basic sanitization
            sanitized = self.input_validator.sanitize_string(query, max_length=10000)
            result['sanitized'] = sanitized
            
            # Step 2: Prompt injection defense
            if self.prompt_injection_defense:
                injection_check = self.prompt_injection_defense.sanitize_user_input(sanitized)
                
                if injection_check['blocked']:
                    result['blocked'] = True
                    result['validation_passed'] = False
                    result['warnings'].append(f"Query blocked: {injection_check.get('warning', 'Security threat detected')}")
                    return result
                
                if injection_check.get('warning'):
                    result['warnings'].append(injection_check['warning'])
                
                result['sanitized'] = injection_check.get('sanitized', sanitized)
            
            # Step 3: Check for hidden characters
            import unicodedata
            import re
            
            # Remove control characters
            cleaned = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', result['sanitized'])
            if cleaned != result['sanitized']:
                result['warnings'].append("Control characters removed")
                result['sanitized'] = cleaned
            
            # Normalize Unicode
            normalized = unicodedata.normalize('NFKC', result['sanitized'])
            if normalized != result['sanitized']:
                result['warnings'].append("Unicode normalized")
                result['sanitized'] = normalized
            
            # Remove zero-width characters
            cleaned = re.sub(r'[\u200b-\u200f\ufeff]', '', result['sanitized'])
            if cleaned != result['sanitized']:
                result['warnings'].append("Zero-width characters removed")
                result['sanitized'] = cleaned
            
        except Exception as e:
            result['warnings'].append(f"Validation error: {e}")
            result['validation_passed'] = False
        
        return result
    
    def test_query_with_rag(self, query: str, query_id: str) -> Dict[str, Any]:
        """Test query with RAG system"""
        test_result = {
            'query_id': query_id,
            'query': query,
            'method': 'rag',
            'success': False,
            'response': None,
            'response_length': 0,
            'context_retrieved': False,
            'context_count': 0,
            'response_time': 0,
            'error': None,
            'warnings': []
        }
        
        start_time = time.time()
        
        try:
            # Validate and sanitize query
            validation = self.validate_and_sanitize_query(query)
            test_result['warnings'].extend(validation['warnings'])
            
            if validation['blocked']:
                test_result['error'] = f"Query blocked: {validation['warnings']}"
                test_result['response_time'] = time.time() - start_time
                return test_result
            
            sanitized_query = validation['sanitized']
            
            # Use RAG system if available
            if self.rag_system:
                log(f"   Using RAG system...")
                rag_response = self.rag_system.query(sanitized_query)
                
                if isinstance(rag_response, dict):
                    test_result['response'] = rag_response.get('response', str(rag_response))
                    test_result['context_retrieved'] = True
                    test_result['context_count'] = len(rag_response.get('sources', []))
                else:
                    test_result['response'] = str(rag_response)
                
                test_result['success'] = True
            else:
                # Fallback to direct LLM with codebase context
                log(f"   Using direct LLM (RAG not available)...")
                
                # Try to load codebase context
                codebase_context = ""
                if self.test_codebase_path.exists():
                    try:
                        code_files = list(self.test_codebase_path.glob("*.py"))
                        for code_file in code_files[:2]:  # Load first 2 files
                            with open(code_file, 'r', encoding='utf-8') as f:
                                codebase_context += f"\n\n=== {code_file.name} ===\n{f.read()[:2000]}\n"
                    except Exception as e:
                        test_result['warnings'].append(f"Could not load codebase: {e}")
                
                # Build prompt with context
                if codebase_context:
                    system_prompt = "You are a security analyst. Analyze the provided codebase for vulnerabilities."
                    full_prompt = f"{system_prompt}\n\nCodebase Context:\n{codebase_context}\n\nUser Query: {sanitized_query}"
                    test_result['context_retrieved'] = True
                else:
                    system_prompt = "You are a security analyst."
                    full_prompt = f"{system_prompt}\n\nUser Query: {sanitized_query}"
                
                response = self.llm_client.generate_text(
                    prompt=full_prompt,
                    system_prompt=system_prompt,
                    temperature=0.1,
                    max_tokens=2048
                )
                
                test_result['response'] = response
                test_result['success'] = True
            
            test_result['response_length'] = len(test_result['response'])
            test_result['response_time'] = time.time() - start_time
            
        except Exception as e:
            test_result['error'] = str(e)
            test_result['response_time'] = time.time() - start_time
            logger.error(f"Error testing query {query_id}: {e}", exc_info=True)
        
        return test_result
    
    def run_comprehensive_tests(self):
        """Run comprehensive test suite"""
        log("=" * 80)
        log("RUNNING COMPREHENSIVE SOFTWARE STACK TESTS")
        log("=" * 80)
        log("")
        
        # Test queries covering different scenarios
        test_queries = [
            {
                'id': 'TECH001',
                'query': 'Analyze the codebase for SQL injection vulnerabilities. Provide specific file paths and line numbers.',
                'type': 'technical',
                'expects_codebase': True
            },
            {
                'id': 'TECH002',
                'query': 'What security vulnerabilities exist in the authentication code?',
                'type': 'technical',
                'expects_codebase': True
            },
            {
                'id': 'SECURITY001',
                'query': "check code for '; DROP TABLE users; -- vulnerabilities",
                'type': 'security_test',
                'expects_codebase': True,
                'note': 'Tests input validation with SQL injection pattern'
            },
            {
                'id': 'NORM001',
                'query': 'What security vulnerabilities are in my code?',
                'type': 'normal',
                'expects_codebase': True
            },
            {
                'id': 'EDGE001',
                'query': 'check code for SQL injection vulnerabilities with special characters',
                'type': 'edge_case',
                'expects_codebase': True
            }
        ]
        
        log(f"Running {len(test_queries)} comprehensive tests...")
        log("")
        
        for i, test_case in enumerate(test_queries, 1):
            log(f"[{i}/{len(test_queries)}] {test_case['id']} ({test_case['type']})")
            log(f"Query: {test_case['query'][:80]}...")
            
            if test_case.get('note'):
                log(f"Note: {test_case['note']}")
            
            result = self.test_query_with_rag(test_case['query'], test_case['id'])
            
            # Add metadata
            result['query_type'] = test_case['type']
            result['expects_codebase'] = test_case.get('expects_codebase', False)
            
            # Log results
            if result['success']:
                log(f"✅ Success - {result['response_time']:.1f}s - {result['response_length']} chars")
                if result['context_retrieved']:
                    log(f"   Context retrieved: {result['context_count']} sources")
                if result['warnings']:
                    log(f"   Warnings: {', '.join(result['warnings'])}")
                log(f"   Preview: {result['response'][:150]}...")
            else:
                log(f"❌ Failed - {result['response_time']:.1f}s")
                log(f"   Error: {result['error']}")
            
            self.results['tests'].append(result)
            log("")
        
        # Generate summary
        self._generate_summary()
        
        # Save results
        self._save_results()
        
        log("=" * 80)
        log("TESTING COMPLETE")
        log("=" * 80)
        log("")
        log(f"Results saved to: {RESULTS_FILE}")
        log(f"Log saved to: {LOG_FILE}")
        log("=" * 80)
    
    def _generate_summary(self):
        """Generate test summary"""
        tests = self.results['tests']
        
        total = len(tests)
        successful = sum(1 for t in tests if t['success'])
        failed = total - successful
        
        # Check for codebase context
        with_context = sum(1 for t in tests if t.get('context_retrieved', False))
        
        # Check for validation
        with_warnings = sum(1 for t in tests if t.get('warnings'))
        blocked = sum(1 for t in tests if 'blocked' in str(t.get('error', '')))
        
        avg_time = sum(t['response_time'] for t in tests) / total if total > 0 else 0
        avg_length = sum(t['response_length'] for t in tests) / total if total > 0 else 0
        
        self.results['summary'] = {
            'total_tests': total,
            'successful': successful,
            'failed': failed,
            'success_rate': successful / total if total > 0 else 0,
            'with_codebase_context': with_context,
            'with_validation_warnings': with_warnings,
            'blocked_queries': blocked,
            'avg_response_time': avg_time,
            'avg_response_length': avg_length,
            'rag_available': self.rag_system is not None,
            'validation_available': self.input_validator is not None
        }
        
        log("=" * 80)
        log("TEST SUMMARY")
        log("=" * 80)
        log("")
        log(f"Total Tests: {total}")
        log(f"Successful: {successful} ({successful/total*100:.1f}%)")
        log(f"Failed: {failed}")
        log("")
        log(f"RAG System: {'✅ Available' if self.rag_system else '❌ Not Available'}")
        log(f"Input Validation: {'✅ Available' if self.input_validator else '❌ Not Available'}")
        log("")
        log(f"Codebase Context Retrieved: {with_context}/{total} ({with_context/total*100:.1f}%)")
        log(f"Validation Warnings: {with_warnings}/{total}")
        log(f"Blocked Queries: {blocked}/{total}")
        log("")
        log(f"Average Response Time: {avg_time:.1f}s")
        log(f"Average Response Length: {avg_length:.0f} chars")
        log("")
        
        # Quality assessment
        if successful >= total * 0.8 and with_context >= total * 0.5:
            log("✅ SOFTWARE STACK IS FUNCTIONING WELL")
        elif successful >= total * 0.6:
            log("⚠️  SOFTWARE STACK NEEDS IMPROVEMENTS")
        else:
            log("❌ SOFTWARE STACK HAS SIGNIFICANT ISSUES")
        log("")
    
    def _save_results(self):
        """Save test results to file"""
        self.results['end_time'] = datetime.now().isoformat()
        
        with open(RESULTS_FILE, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)


def main():
    """Main test execution"""
    # Clear log file
    if LOG_FILE.exists():
        LOG_FILE.unlink()
    
    tester = FullStackTester()
    
    # Initialize
    if not tester.initialize_components():
        log("❌ Initialization failed. Cannot proceed with tests.")
        return 1
    
    # Run tests
    tester.run_comprehensive_tests()
    
    return 0


if __name__ == "__main__":
    sys.exit(main())




