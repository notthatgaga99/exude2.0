"""
Improved Test System with Performance Optimizations
- Response caching
- Adaptive token limits
- Smart context selection
- Parallel execution
- Quality validation
"""

import json
import time
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.config import get_config
from shared.llm.llm_client import LLMClient
from holistic_security.input_validator import InputValidator
from holistic_security.prompt_injection_defense import PromptInjectionDefense


class ResponseCache:
    """Simple in-memory response cache"""
    
    def __init__(self, ttl_seconds: int = 3600):
        self.cache = {}
        self.ttl = ttl_seconds
    
    def _get_cache_key(self, query: str, codebase_hash: str) -> str:
        """Generate cache key from query and codebase"""
        combined = f"{query}::{codebase_hash}"
        return hashlib.md5(combined.encode()).hexdigest()
    
    def get(self, query: str, codebase_hash: str) -> Optional[str]:
        """Get cached response if available and not expired"""
        key = self._get_cache_key(query, codebase_hash)
        if key in self.cache:
            entry = self.cache[key]
            if time.time() - entry['timestamp'] < self.ttl:
                return entry['response']
            else:
                del self.cache[key]
        return None
    
    def set(self, query: str, codebase_hash: str, response: str):
        """Cache a response"""
        key = self._get_cache_key(query, codebase_hash)
        self.cache[key] = {
            'response': response,
            'timestamp': time.time()
        }


class ImprovedTestSystem:
    """Improved test system with optimizations"""
    
    def __init__(self):
        self.config = get_config()
        self.llm_client = LLMClient(self.config)
        self.input_validator = InputValidator()
        self.prompt_defense = PromptInjectionDefense()
        self.cache = ResponseCache(ttl_seconds=3600)
    
    def get_codebase_hash(self, codebase_path: Path) -> str:
        """Generate hash of codebase for caching"""
        files = sorted(codebase_path.glob("*.py"))
        content = ""
        for f in files:
            try:
                content += f.read_text(encoding='utf-8')
            except:
                pass
        return hashlib.md5(content.encode()).hexdigest()
    
    def get_adaptive_token_limit(self, query: str, category: str) -> int:
        """Adaptive token limits based on query complexity"""
        # Simple queries: fewer tokens
        simple_keywords = ["find", "list", "show", "check"]
        if any(kw in query.lower() for kw in simple_keywords) and len(query) < 50:
            return 2048
        
        # Complex queries: more tokens
        complex_keywords = ["analyze", "comprehensive", "detailed", "create", "design"]
        if any(kw in query.lower() for kw in complex_keywords) or len(query) > 200:
            return 8192
        
        # Medium queries: default
        return 4096
    
    def smart_context_selection(self, codebase_path: Path, query: str, max_chars: int = 3000) -> str:
        """Select relevant context based on query keywords"""
        code_files = list(codebase_path.glob("*.py"))
        query_lower = query.lower()
        
        # Extract keywords from query
        keywords = []
        for word in query_lower.split():
            if len(word) > 4:  # Only meaningful words
                keywords.append(word)
        
        context_parts = []
        total_chars = 0
        
        # Prioritize files that match keywords
        scored_files = []
        for code_file in code_files:
            try:
                content = code_file.read_text(encoding='utf-8')
                score = sum(1 for kw in keywords if kw in content.lower())
                scored_files.append((score, code_file, content))
            except:
                pass
        
        # Sort by relevance
        scored_files.sort(reverse=True, key=lambda x: x[0])
        
        # Add files until we hit char limit
        for score, code_file, content in scored_files:
            if total_chars + len(content) <= max_chars:
                context_parts.append(f"\n\n=== {code_file.name} ===\n{content}\n")
                total_chars += len(content)
            else:
                # Add partial file if there's space
                remaining = max_chars - total_chars
                if remaining > 500:  # Only if meaningful amount
                    context_parts.append(f"\n\n=== {code_file.name} (partial) ===\n{content[:remaining]}...\n")
                break
        
        return "".join(context_parts)
    
    def validate_response_quality(self, response: str, query: str) -> Dict[str, Any]:
        """Validate response quality automatically"""
        quality = {
            "has_code": "```" in response or "def " in response or "class " in response,
            "has_file_refs": any(ext in response for ext in [".py", ".txt", ".md"]),
            "has_line_numbers": "line " in response.lower() or "Line " in response,
            "has_severity": any(word in response.lower() for word in ["severity", "critical", "high", "medium", "low"]),
            "has_recommendations": any(word in response.lower() for word in ["recommend", "suggest", "should", "fix"]),
            "length_adequate": len(response) > 500,
            "wrapper_mentioned": "wrapper" in response.lower() or "adapter" in response.lower() or "middleware" in response.lower()
        }
        
        quality_score = sum(quality.values()) / len(quality)
        
        return {
            "score": quality_score,
            "metrics": quality,
            "passed": quality_score >= 0.7  # 70% threshold
        }
    
    def analyze_with_improvements(
        self,
        codebase_path: Path,
        query: str,
        category: str
    ) -> Dict[str, Any]:
        """Analyze with all improvements applied"""
        
        result = {
            "query": query,
            "category": category,
            "codebase_path": str(codebase_path),
            "response": "",
            "response_time": 0,
            "success": False,
            "cached": False,
            "quality": {},
            "token_limit": 0
        }
        
        start_time = time.time()
        
        try:
            # Get codebase hash for caching
            codebase_hash = self.get_codebase_hash(codebase_path)
            
            # Check cache first
            cached_response = self.cache.get(query, codebase_hash)
            if cached_response:
                result["response"] = cached_response
                result["cached"] = True
                result["success"] = True
                result["response_time"] = time.time() - start_time
                return result
            
            # Sanitize query
            safe_query = self.prompt_defense.sanitize_user_input(query)
            
            # Smart context selection
            codebase_context = self.smart_context_selection(codebase_path, safe_query)
            
            # Load requirements if exists
            requirements_file = codebase_path / "requirements.txt"
            if requirements_file.exists():
                with open(requirements_file, 'r') as f:
                    requirements_content = f.read()
                    codebase_context += f"\n\n=== requirements.txt ===\n{requirements_content}\n"
            
            # Adaptive token limit
            token_limit = self.get_adaptive_token_limit(safe_query, category)
            result["token_limit"] = token_limit
            
            # Build system prompt
            system_prompt = f"""You are an expert security analyst specializing in legacy code, dependency conflicts, and security wrapper patterns.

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
            
            # Call LLM with adaptive token limit
            response = self.llm_client.generate_text(
                prompt=full_prompt,
                system_prompt=system_prompt,
                temperature=0.1,
                max_tokens=token_limit
            )
            
            result["response"] = response
            result["success"] = True
            
            # Cache the response
            self.cache.set(query, codebase_hash, response)
            
            # Validate quality
            quality = self.validate_response_quality(response, safe_query)
            result["quality"] = quality
            
        except Exception as e:
            import traceback
            result["error"] = str(e)
            result["traceback"] = traceback.format_exc()
            result["success"] = False
            result["response_time"] = time.time() - start_time
            return result
        
        result["response_time"] = time.time() - start_time
        return result
    
    def run_parallel_tests(
        self,
        codebase_path: Path,
        test_queries: List[Dict[str, Any]],
        max_workers: int = 3
    ) -> Dict[str, Any]:
        """Run tests in parallel for faster execution"""
        
        results = {
            "tests": [],
            "summary": {},
            "cache_stats": {
                "hits": 0,
                "misses": 0
            }
        }
        
        print(f"Running {len(test_queries)} tests with {max_workers} parallel workers...")
        print()
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tests
            future_to_test = {
                executor.submit(
                    self.analyze_with_improvements,
                    codebase_path,
                    test["query"],
                    test.get("category", "general")
                ): test
                for test in test_queries
            }
            
            # Collect results as they complete
            for i, future in enumerate(as_completed(future_to_test), 1):
                test = future_to_test[future]
                try:
                    test_result = future.result()
                    test_result["expected_behavior"] = test.get("expected", "")
                    results["tests"].append(test_result)
                    
                    # Track cache stats
                    if test_result.get("cached", False):
                        results["cache_stats"]["hits"] += 1
                    else:
                        results["cache_stats"]["misses"] += 1
                    
                    status = "[CACHED]" if test_result.get("cached") else "[OK]"
                    quality = test_result.get("quality", {}).get("score", 0)
                    print(f"[{i}/{len(test_queries)}] {status} [{test.get('category', 'general').upper()}] "
                          f"{test['query'][:50]}... ({test_result['response_time']:.1f}s, quality: {quality:.2f})")
                    
                except Exception as e:
                    print(f"[{i}/{len(test_queries)}] [FAILED] {test['query'][:50]}... Error: {str(e)[:50]}")
                    results["tests"].append({
                        "query": test["query"],
                        "category": test.get("category", "general"),
                        "success": False,
                        "error": str(e)
                    })
                    results["cache_stats"]["misses"] += 1
        
        # Calculate summary
        successful = sum(1 for t in results["tests"] if t.get("success", False))
        avg_time = sum(t.get("response_time", 0) for t in results["tests"]) / len(results["tests"]) if results["tests"] else 0
        avg_quality = sum(t.get("quality", {}).get("score", 0) for t in results["tests"]) / len(results["tests"]) if results["tests"] else 0
        
        results["summary"] = {
            "total_tests": len(test_queries),
            "successful": successful,
            "success_rate": successful / len(test_queries) if test_queries else 0,
            "average_response_time": avg_time,
            "average_quality_score": avg_quality,
            "cache_hit_rate": results["cache_stats"]["hits"] / len(test_queries) if test_queries else 0
        }
        
        return results


if __name__ == "__main__":
    # Example usage
    system = ImprovedTestSystem()
    
    # Test with a simple codebase
    test_codebase = Path(__file__).parent / "test_codebases" / "intensive_legacy"
    
    if not test_codebase.exists():
        print(f"Test codebase not found: {test_codebase}")
        print("Please run intensive tests first to create the codebase")
        sys.exit(1)
    
    test_queries = [
        {
            "category": "easy",
            "query": "Find all SQL injection vulnerabilities",
            "expected": "Should find SQL injection issues"
        },
        {
            "category": "easy",
            "query": "List all hardcoded secrets",
            "expected": "Should identify hardcoded values"
        }
    ]
    
    print("=" * 80)
    print("IMPROVED TEST SYSTEM DEMONSTRATION")
    print("=" * 80)
    print()
    
    results = system.run_parallel_tests(test_codebase, test_queries, max_workers=2)
    
    print()
    print("=" * 80)
    print("RESULTS SUMMARY")
    print("=" * 80)
    print(f"Total Tests: {results['summary']['total_tests']}")
    print(f"Successful: {results['summary']['successful']}")
    print(f"Success Rate: {results['summary']['success_rate']*100:.1f}%")
    print(f"Average Response Time: {results['summary']['average_response_time']:.1f}s")
    print(f"Average Quality Score: {results['summary']['average_quality_score']:.2f}")
    print(f"Cache Hit Rate: {results['summary']['cache_hit_rate']*100:.1f}%")
    print(f"Cache Hits: {results['cache_stats']['hits']}")
    print(f"Cache Misses: {results['cache_stats']['misses']}")
    print()

