"""
Optimized Full Stack Test - With Performance Improvements
Implements:
1. Timeout management
2. Response caching
3. Optimized codebase context loading
4. Better error handling
5. Progress monitoring
"""

import sys
import json
import time
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, Optional
from functools import lru_cache

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 80)
print("OPTIMIZED FULL SOFTWARE STACK TEST")
print("=" * 80)
print()

results = {
    'start_time': datetime.now().isoformat(),
    'components': {},
    'tests': [],
    'summary': {},
    'optimizations': {
        'timeout_enabled': True,
        'caching_enabled': True,
        'context_optimization': True
    }
}

# Response cache
response_cache = {}

# Configuration
TIMEOUT_SECONDS = 60  # 1 minute timeout
MAX_CONTEXT_SIZE = 1500  # Reduced from 2000
CACHE_TTL = 3600  # 1 hour cache TTL


def get_cache_key(query: str) -> str:
    """Generate cache key for query"""
    return hashlib.md5(query.encode()).hexdigest()


def load_codebase_context_optimized(codebase_path: Path, query: str, max_size: int = MAX_CONTEXT_SIZE) -> str:
    """Load codebase context intelligently based on query"""
    if not codebase_path.exists():
        return ""
    
    context_parts = []
    
    # Analyze query to determine relevant files
    query_lower = query.lower()
    
    # Determine which files are relevant
    code_files = list(codebase_path.glob("*.py"))
    
    # If query mentions specific files, prioritize them
    relevant_files = []
    for code_file in code_files:
        if code_file.stem.lower() in query_lower:
            relevant_files.insert(0, code_file)
        else:
            relevant_files.append(code_file)
    
    # Load files intelligently
    total_size = 0
    for code_file in relevant_files[:2]:  # Max 2 files
        try:
            with open(code_file, 'r', encoding='utf-8') as f:
                content = f.read()
                
                # If file is too large, extract relevant parts
                if len(content) > max_size:
                    # Try to find relevant sections based on query keywords
                    lines = content.split('\n')
                    relevant_lines = []
                    
                    # Look for function definitions, class definitions, or query keywords
                    for i, line in enumerate(lines):
                        if any(keyword in line.lower() for keyword in ['def ', 'class ', '@app.route']):
                            # Include function/class and next 20 lines
                            relevant_lines.extend(lines[max(0, i-2):i+20])
                            if len('\n'.join(relevant_lines)) > max_size:
                                break
                    
                    if relevant_lines:
                        content = '\n'.join(relevant_lines[:max_size//50])  # Approximate line limit
                    else:
                        # Fallback: take first N characters
                        content = content[:max_size]
                
                context_parts.append(f"\n\n=== {code_file.name} ===\n{content}\n")
                total_size += len(content)
                
                if total_size > max_size * 1.5:  # Allow some overflow
                    break
                    
        except Exception as e:
            print(f"   Warning: Could not load {code_file.name}: {e}")
            continue
    
    return ''.join(context_parts)


def generate_with_timeout(llm_client, prompt: str, system_prompt: str, timeout: int = TIMEOUT_SECONDS) -> Optional[str]:
    """Generate response with timeout"""
    import signal
    import threading
    
    result = {'response': None, 'error': None}
    
    def call_llm():
        try:
            response = llm_client.generate_text(
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=0.1,
                max_tokens=2048
            )
            result['response'] = response
        except Exception as e:
            result['error'] = str(e)
    
    # Run in thread with timeout
    thread = threading.Thread(target=call_llm)
    thread.daemon = True
    thread.start()
    thread.join(timeout=timeout)
    
    if thread.is_alive():
        return None  # Timeout
    
    if result['error']:
        raise Exception(result['error'])
    
    return result['response']


# Test 1: Configuration
print("[1/7] Testing Configuration...")
try:
    from shared.config import get_config
    config = get_config()
    results['components']['config'] = {'status': 'success', 'provider': config.get('llm', {}).get('provider', 'unknown')}
    print(f"✅ Configuration loaded: {results['components']['config']['provider']}")
except Exception as e:
    results['components']['config'] = {'status': 'failed', 'error': str(e)}
    print(f"❌ Configuration failed: {e}")
    sys.exit(1)
print()

# Test 2: Input Validation
print("[2/7] Testing Input Validation...")
try:
    from holistic_security.input_validator import InputValidator
    from holistic_security.prompt_injection_defense import PromptInjectionDefense
    validator = InputValidator()
    defense = PromptInjectionDefense()
    results['components']['input_validation'] = {'status': 'success', 'available': True}
    print("✅ Input validation available")
except Exception as e:
    results['components']['input_validation'] = {'status': 'failed', 'error': str(e)}
    print(f"⚠️  Input validation not available: {e}")
    validator = None
    defense = None
print()

# Test 3: LLM Client
print("[3/7] Testing LLM Client...")
try:
    from shared.llm import get_llm_client
    llm_client = get_llm_client(config)
    results['components']['llm'] = {'status': 'success', 'type': llm_client.__class__.__name__}
    print(f"✅ LLM client: {llm_client.__class__.__name__}")
except Exception as e:
    results['components']['llm'] = {'status': 'failed', 'error': str(e)}
    print(f"❌ LLM client failed: {e}")
    sys.exit(1)
print()

# Test 4: RAG System (with graceful fallback)
print("[4/7] Testing RAG System...")
rag_system = None
try:
    from exude.rag.rag_system import RAGSystem
    rag_system = RAGSystem(config=config)
    results['components']['rag'] = {'status': 'success'}
    print("✅ RAG system initialized")
except Exception as e:
    results['components']['rag'] = {'status': 'failed', 'error': str(e), 'fallback': 'direct_llm'}
    print(f"⚠️  RAG system not available: {e}")
    print("   Using direct LLM with codebase context (graceful fallback)")
    rag_system = None
print()

# Test 5: Test Codebase
print("[5/7] Checking Test Codebase...")
test_codebase = Path(__file__).parent / "test_codebases" / "comprehensive_vulnerabilities"
if test_codebase.exists():
    codebase_files = list(test_codebase.glob("*.py"))
    results['components']['codebase'] = {
        'status': 'success',
        'path': str(test_codebase),
        'file_count': len(codebase_files)
    }
    print(f"✅ Test codebase found: {len(codebase_files)} Python files")
else:
    results['components']['codebase'] = {'status': 'not_found'}
    print(f"⚠️  Test codebase not found")
print()

# Test 6: LLM Connection
print("[6/7] Testing LLM Connection...")
try:
    test_response = llm_client.generate_text("test", max_tokens=10)
    results['components']['llm_connection'] = {'status': 'success', 'test_response_length': len(test_response)}
    print(f"✅ LLM connection works")
except Exception as e:
    results['components']['llm_connection'] = {'status': 'failed', 'error': str(e)}
    print(f"❌ LLM connection failed: {e}")
    sys.exit(1)
print()

# Test 7: Optimized Query Tests
print("[7/7] Running Optimized Query Tests...")
print()

test_queries = [
    {
        'id': 'OPT001',
        'query': 'Analyze the codebase for SQL injection vulnerabilities. Provide specific file paths and line numbers.',
        'expects_codebase': True
    },
    {
        'id': 'OPT002',
        'query': "check code for '; DROP TABLE users; -- vulnerabilities",
        'expects_codebase': True,
        'note': 'Tests input validation with SQL injection'
    },
    {
        'id': 'OPT003',
        'query': 'What security vulnerabilities exist in the authentication code?',
        'expects_codebase': True
    }
]

for i, test_case in enumerate(test_queries, 1):
    print(f"[{i}/{len(test_queries)}] {test_case['id']}: {test_case['query'][:60]}...")
    
    test_result = {
        'query_id': test_case['id'],
        'query': test_case['query'],
        'success': False,
        'response_length': 0,
        'response_time': 0,
        'used_rag': False,
        'used_validation': False,
        'used_cache': False,
        'context_retrieved': False,
        'timeout': False,
        'error': None
    }
    
    start_time = time.time()
    
    try:
        # Check cache first
        cache_key = get_cache_key(test_case['query'])
        if cache_key in response_cache:
            cached_result = response_cache[cache_key]
            if time.time() - cached_result['timestamp'] < CACHE_TTL:
                test_result['response'] = cached_result['response']
                test_result['success'] = True
                test_result['used_cache'] = True
                test_result['response_length'] = len(test_result['response'])
                test_result['response_time'] = time.time() - start_time
                print(f"   ✅ Success (CACHED) - {test_result['response_time']:.2f}s - {test_result['response_length']} chars")
                results['tests'].append(test_result)
                print()
                continue
        
        # Step 1: Validate and sanitize
        if validator and defense:
            sanitized = validator.sanitize_string(test_case['query'])
            injection_check = defense.sanitize_user_input(sanitized)
            
            if injection_check.get('blocked'):
                test_result['error'] = f"Query blocked: {injection_check.get('warning')}"
                test_result['used_validation'] = True
                print(f"   ⚠️  Query blocked by security check")
            else:
                safe_query = injection_check.get('sanitized', sanitized)
                test_result['used_validation'] = True
        else:
            safe_query = test_case['query']
        
        # Step 2: Load optimized codebase context
        codebase_context = ""
        if test_codebase.exists() and not test_result.get('error'):
            codebase_context = load_codebase_context_optimized(test_codebase, safe_query, MAX_CONTEXT_SIZE)
            if codebase_context:
                test_result['context_retrieved'] = True
        
        # Step 3: Generate response with timeout
        if not test_result.get('error'):
            system_prompt = "You are a security analyst. Provide concise, specific analysis with file paths and line numbers."
            
            if codebase_context:
                full_prompt = f"{system_prompt}\n\nCodebase Context:\n{codebase_context}\n\nUser Query: {safe_query}\n\nProvide a concise analysis focusing on specific vulnerabilities with file paths and line numbers."
            else:
                full_prompt = f"{system_prompt}\n\nUser Query: {safe_query}"
            
            print("   Generating response (with timeout)...")
            
            # Use timeout wrapper
            response = generate_with_timeout(
                llm_client,
                full_prompt,
                system_prompt,
                timeout=TIMEOUT_SECONDS
            )
            
            if response is None:
                test_result['timeout'] = True
                test_result['error'] = f"Response timeout after {TIMEOUT_SECONDS} seconds"
                print(f"   ⚠️  Timeout after {TIMEOUT_SECONDS}s")
            else:
                test_result['response'] = response
                test_result['success'] = True
                
                # Cache the response
                response_cache[cache_key] = {
                    'response': response,
                    'timestamp': time.time()
                }
        
        test_result['response_length'] = len(test_result.get('response', ''))
        test_result['response_time'] = time.time() - start_time
        
        if test_result['success']:
            print(f"   ✅ Success - {test_result['response_time']:.1f}s - {test_result['response_length']} chars")
            if test_result['used_cache']:
                print(f"      Cache: ✅")
            if test_result['used_validation']:
                print(f"      Validation: ✅")
            if test_result['context_retrieved']:
                print(f"      Codebase Context: ✅ (optimized)")
            print(f"      Preview: {test_result['response'][:100]}...")
        else:
            print(f"   ❌ Failed: {test_result.get('error', 'Unknown error')}")
    
    except Exception as e:
        test_result['error'] = str(e)
        test_result['response_time'] = time.time() - start_time
        print(f"   ❌ Error: {e}")
    
    results['tests'].append(test_result)
    print()

# Generate Summary
print("=" * 80)
print("OPTIMIZED TEST SUMMARY")
print("=" * 80)
print()

total = len(results['tests'])
successful = sum(1 for t in results['tests'] if t['success'])
with_cache = sum(1 for t in results['tests'] if t.get('used_cache', False))
with_validation = sum(1 for t in results['tests'] if t.get('used_validation', False))
with_context = sum(1 for t in results['tests'] if t.get('context_retrieved', False))
timeouts = sum(1 for t in results['tests'] if t.get('timeout', False))

avg_time = sum(t['response_time'] for t in results['tests']) / total if total > 0 else 0
max_time = max((t['response_time'] for t in results['tests']), default=0)

results['summary'] = {
    'total_tests': total,
    'successful': successful,
    'success_rate': successful / total if total > 0 else 0,
    'cache_hits': with_cache,
    'validation_used': with_validation,
    'context_retrieved': with_context,
    'timeouts': timeouts,
    'avg_response_time': avg_time,
    'max_response_time': max_time,
    'rag_available': rag_system is not None,
    'validation_available': validator is not None,
    'optimizations_applied': ['timeout', 'caching', 'context_optimization']
}

print(f"Total Tests: {total}")
print(f"Successful: {successful} ({successful/total*100:.1f}%)")
print(f"Cache Hits: {with_cache}/{total}")
print(f"Timeouts: {timeouts}/{total}")
print()
print(f"Average Response Time: {avg_time:.1f}s")
print(f"Max Response Time: {max_time:.1f}s")
print()
print(f"RAG System: {'✅ Available' if rag_system else '⚠️  Not Available (using fallback)'}")
print(f"Input Validation: {'✅ Available' if validator else '❌ Not Available'}")
print(f"Codebase Context: {'✅ Retrieved' if with_context > 0 else '❌ Not Retrieved'} ({with_context}/{total})")
print()

if successful >= total * 0.8 and avg_time < 120:  # 2 minutes
    print("✅ OPTIMIZED SYSTEM IS FUNCTIONING WELL")
elif successful >= total * 0.6:
    print("⚠️  SYSTEM NEEDS FURTHER OPTIMIZATION")
else:
    print("❌ SYSTEM HAS SIGNIFICANT ISSUES")

print()

# Save results
results['end_time'] = datetime.now().isoformat()
results_file = Path(__file__).parent / "optimized_stack_test_results.json"
with open(results_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, ensure_ascii=False)

print(f"Results saved to: {results_file}")
print("=" * 80)




