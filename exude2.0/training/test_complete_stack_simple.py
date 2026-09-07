"""
Simple Full Stack Test - Direct Output
Tests the complete software stack with immediate feedback
"""

import sys
import json
import time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

print("=" * 80)
print("FULL SOFTWARE STACK TEST")
print("=" * 80)
print()

results = {
    'start_time': datetime.now().isoformat(),
    'components': {},
    'tests': [],
    'summary': {}
}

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
print()

# Test 2: Input Validation
print("[2/7] Testing Input Validation...")
try:
    from holistic_security.input_validator import InputValidator
    from holistic_security.prompt_injection_defense import PromptInjectionDefense
    validator = InputValidator()
    defense = PromptInjectionDefense()
    
    # Test with SQL injection query
    test_query = "check code for '; DROP TABLE users; -- vulnerabilities"
    sanitized = validator.sanitize_string(test_query)
    injection_check = defense.sanitize_user_input(sanitized)
    
    results['components']['input_validation'] = {
        'status': 'success',
        'validator_available': True,
        'defense_available': True,
        'test_query_sanitized': sanitized != test_query,
        'injection_blocked': injection_check.get('blocked', False)
    }
    print(f"✅ Input validation available")
    print(f"   Test query sanitized: {sanitized != test_query}")
    print(f"   Injection blocked: {injection_check.get('blocked', False)}")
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

# Test 4: RAG System
print("[4/7] Testing RAG System...")
try:
    from exude.rag.rag_system import RAGSystem
    rag_system = RAGSystem(config=config)
    results['components']['rag'] = {'status': 'success'}
    print("✅ RAG system initialized")
except Exception as e:
    results['components']['rag'] = {'status': 'failed', 'error': str(e)}
    print(f"⚠️  RAG system not available: {e}")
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
    for f in codebase_files[:3]:
        print(f"   - {f.name}")
else:
    results['components']['codebase'] = {'status': 'not_found'}
    print(f"⚠️  Test codebase not found")
print()

# Test 6: LLM Connection
print("[6/7] Testing LLM Connection...")
try:
    if hasattr(llm_client, 'list_models'):
        models = llm_client.list_models()
        results['components']['llm_connection'] = {'status': 'success', 'model_count': len(models)}
        print(f"✅ LLM connection works: {len(models)} models")
    else:
        test_response = llm_client.generate_text("test", max_tokens=10)
        results['components']['llm_connection'] = {'status': 'success', 'test_response_length': len(test_response)}
        print(f"✅ LLM connection works")
except Exception as e:
    results['components']['llm_connection'] = {'status': 'failed', 'error': str(e)}
    print(f"❌ LLM connection failed: {e}")
    sys.exit(1)
print()

# Test 7: Full Stack Query Test
print("[7/7] Running Full Stack Query Tests...")
print()

test_queries = [
    {
        'id': 'TEST001',
        'query': 'Analyze the codebase for SQL injection vulnerabilities. Provide specific file paths and line numbers.',
        'expects_codebase': True
    },
    {
        'id': 'TEST002',
        'query': "check code for '; DROP TABLE users; -- vulnerabilities",
        'expects_codebase': True,
        'note': 'Tests input validation with SQL injection'
    },
    {
        'id': 'TEST003',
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
        'context_retrieved': False,
        'error': None
    }
    
    start_time = time.time()
    
    try:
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
        
        # Step 2: Try RAG first, fallback to direct LLM
        if rag_system and not test_result.get('error'):
            try:
                print("   Using RAG system...")
                rag_response = rag_system.query(safe_query)
                
                if isinstance(rag_response, dict):
                    response = rag_response.get('response', str(rag_response))
                    test_result['used_rag'] = True
                    test_result['context_retrieved'] = len(rag_response.get('sources', [])) > 0
                else:
                    response = str(rag_response)
                    test_result['used_rag'] = True
                
                test_result['success'] = True
                test_result['response'] = response
                
            except Exception as e:
                print(f"   RAG failed, using direct LLM: {e}")
                # Fallback to direct LLM
                if test_codebase.exists():
                    # Load codebase context
                    codebase_context = ""
                    code_files = list(test_codebase.glob("*.py"))
                    for code_file in code_files[:2]:
                        try:
                            with open(code_file, 'r', encoding='utf-8') as f:
                                codebase_context += f"\n\n=== {code_file.name} ===\n{f.read()[:2000]}\n"
                        except:
                            pass
                    
                    if codebase_context:
                        system_prompt = "You are a security analyst. Analyze the provided codebase for vulnerabilities."
                        full_prompt = f"{system_prompt}\n\nCodebase Context:\n{codebase_context}\n\nUser Query: {safe_query}"
                        test_result['context_retrieved'] = True
                    else:
                        system_prompt = "You are a security analyst."
                        full_prompt = f"{system_prompt}\n\nUser Query: {safe_query}"
                else:
                    system_prompt = "You are a security analyst."
                    full_prompt = f"{system_prompt}\n\nUser Query: {safe_query}"
                
                response = llm_client.generate_text(
                    prompt=full_prompt,
                    system_prompt=system_prompt,
                    temperature=0.1,
                    max_tokens=2048
                )
                
                test_result['success'] = True
                test_result['response'] = response
        
        elif not test_result.get('error'):
            # Direct LLM without RAG
            print("   Using direct LLM...")
            if test_codebase.exists():
                codebase_context = ""
                code_files = list(test_codebase.glob("*.py"))
                for code_file in code_files[:2]:
                    try:
                        with open(code_file, 'r', encoding='utf-8') as f:
                            codebase_context += f"\n\n=== {code_file.name} ===\n{f.read()[:2000]}\n"
                    except:
                        pass
                
                if codebase_context:
                    system_prompt = "You are a security analyst. Analyze the provided codebase for vulnerabilities."
                    full_prompt = f"{system_prompt}\n\nCodebase Context:\n{codebase_context}\n\nUser Query: {safe_query}"
                    test_result['context_retrieved'] = True
                else:
                    system_prompt = "You are a security analyst."
                    full_prompt = f"{system_prompt}\n\nUser Query: {safe_query}"
            else:
                system_prompt = "You are a security analyst."
                full_prompt = f"{system_prompt}\n\nUser Query: {safe_query}"
            
            response = llm_client.generate_text(
                prompt=full_prompt,
                system_prompt=system_prompt,
                temperature=0.1,
                max_tokens=2048
            )
            
            test_result['success'] = True
            test_result['response'] = response
        
        test_result['response_length'] = len(test_result.get('response', ''))
        test_result['response_time'] = time.time() - start_time
        
        if test_result['success']:
            print(f"   ✅ Success - {test_result['response_time']:.1f}s - {test_result['response_length']} chars")
            if test_result['used_rag']:
                print(f"      RAG: ✅ | Context: {'✅' if test_result['context_retrieved'] else '❌'}")
            if test_result['used_validation']:
                print(f"      Validation: ✅")
            if test_result['context_retrieved']:
                print(f"      Codebase Context: ✅")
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
print("TEST SUMMARY")
print("=" * 80)
print()

total = len(results['tests'])
successful = sum(1 for t in results['tests'] if t['success'])
with_rag = sum(1 for t in results['tests'] if t.get('used_rag', False))
with_validation = sum(1 for t in results['tests'] if t.get('used_validation', False))
with_context = sum(1 for t in results['tests'] if t.get('context_retrieved', False))

results['summary'] = {
    'total_tests': total,
    'successful': successful,
    'success_rate': successful / total if total > 0 else 0,
    'rag_used': with_rag,
    'validation_used': with_validation,
    'context_retrieved': with_context,
    'rag_available': rag_system is not None,
    'validation_available': validator is not None
}

print(f"Total Tests: {total}")
print(f"Successful: {successful} ({successful/total*100:.1f}%)")
print()
print(f"RAG System: {'✅ Available' if rag_system else '❌ Not Available'} (Used: {with_rag}/{total})")
print(f"Input Validation: {'✅ Available' if validator else '❌ Not Available'} (Used: {with_validation}/{total})")
print(f"Codebase Context: {'✅ Retrieved' if with_context > 0 else '❌ Not Retrieved'} ({with_context}/{total})")
print()

if successful >= total * 0.8 and with_context >= total * 0.5:
    print("✅ SOFTWARE STACK IS FUNCTIONING WELL")
elif successful >= total * 0.6:
    print("⚠️  SOFTWARE STACK NEEDS IMPROVEMENTS")
else:
    print("❌ SOFTWARE STACK HAS SIGNIFICANT ISSUES")

print()

# Save results
results['end_time'] = datetime.now().isoformat()
results_file = Path(__file__).parent / "complete_stack_test_results.json"
with open(results_file, 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, ensure_ascii=False)

print(f"Results saved to: {results_file}")
print("=" * 80)




