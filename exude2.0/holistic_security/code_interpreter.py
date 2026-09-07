"""Code Interpreter for generating custom security solutions and wrappers."""

import logging
import json
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)


class SecurityCodeInterpreter:
    """Generate custom security solutions and wrappers."""
    
    def __init__(self, llm_client=None):
        """Initialize code interpreter.
        
        Args:
            llm_client: LLM client for code generation
        """
        self.llm = llm_client
    
    def generate_solution(self,
                         vulnerability: Dict[str, Any],
                         code_context: Dict[str, Any],
                         constraints: Dict[str, Any] = None) -> Dict[str, Any]:
        """Generate custom solution for vulnerability.
        
        Args:
            vulnerability: Vulnerability dictionary
            code_context: Code context (file, function, code snippet)
            constraints: Constraints (language, framework, etc.)
        
        Returns:
            Solution dictionary with code, wrappers, tests
        """
        if constraints is None:
            constraints = {}
        
        logger.info(f"Generating solution for: {vulnerability.get('type', 'N/A')}")
        
        # 1. Analyze vulnerability
        analysis = self._analyze_vulnerability(vulnerability, code_context)
        
        # 2. Generate solution options
        solutions = self._generate_solutions(analysis, constraints)
        
        # 3. Generate wrapper code
        wrappers = self._generate_wrappers(analysis, solutions)
        
        # 4. Generate test code
        tests = self._generate_tests(wrappers)
        
        return {
            "analysis": analysis,
            "solutions": solutions,
            "wrappers": wrappers,
            "tests": tests,
            "implementation_guide": self._generate_guide(solutions, wrappers)
        }
    
    def _analyze_vulnerability(self, vuln: Dict, code: Dict) -> Dict[str, Any]:
        """Analyze vulnerability in code context."""
        if not self.llm:
            return self._default_analysis(vuln, code)
        
        prompt = f"""
        Analyze vulnerability in code context:
        
        Vulnerability:
        - Type: {vuln.get('type', 'N/A')}
        - Location: {vuln.get('file', 'N/A')}:{vuln.get('line', 'N/A')}
        - Description: {vuln.get('description', 'N/A')}
        - Severity: {vuln.get('severity', 'N/A')}
        
        Code Context:
        - Function: {code.get('function', 'N/A')}
        - Code: {code.get('code_snippet', 'N/A')}
        - Language: {code.get('language', 'N/A')}
        
        Analyze in JSON:
        {{
            "root_cause": "root_cause_description",
            "attack_vector": "how_attack_works",
            "impact": "what_can_be_affected",
            "why_standard_fix_fails": "reason_if_applicable"
        }}
        """
        
        try:
            analysis = self.llm.generate(prompt)
            return analysis
        except Exception as e:
            logger.error(f"Vulnerability analysis failed: {e}")
            return self._default_analysis(vuln, code)
    
    def _default_analysis(self, vuln: Dict, code: Dict) -> Dict[str, Any]:
        """Default analysis when LLM unavailable."""
        return {
            "root_cause": "Insufficient input validation",
            "attack_vector": "Malicious input exploitation",
            "impact": "Data breach or system compromise",
            "why_standard_fix_fails": "N/A"
        }
    
    def _generate_solutions(self, analysis: Dict, constraints: Dict) -> List[Dict[str, Any]]:
        """Generate solution options."""
        if not self.llm:
            return self._default_solutions(analysis)
        
        prompt = f"""
        Generate solutions for this vulnerability:
        
        Analysis: {json.dumps(analysis, indent=2)}
        Constraints: {json.dumps(constraints, indent=2)}
        
        Provide multiple solution options in JSON:
        {{
            "options": [
                {{
                    "type": "wrapper|fix|architecture",
                    "name": "solution_name",
                    "description": "description",
                    "pros": ["pro1", "pro2"],
                    "cons": ["con1", "con2"],
                    "effort": "Low|Medium|High",
                    "risk_reduction": "High|Medium|Low"
                }}
            ]
        }}
        """
        
        try:
            solutions = self.llm.generate(prompt)
            return solutions.get("options", [])
        except Exception as e:
            logger.error(f"Solution generation failed: {e}")
            return self._default_solutions(analysis)
    
    def _default_solutions(self, analysis: Dict) -> List[Dict[str, Any]]:
        """Default solutions."""
        return [
            {
                "type": "wrapper",
                "name": "Input Validation Wrapper",
                "description": "Wrapper function with input validation",
                "pros": ["Quick to implement", "Low risk"],
                "cons": ["Doesn't fix root cause"],
                "effort": "Low",
                "risk_reduction": "Medium"
            },
            {
                "type": "fix",
                "name": "Proper Code Fix",
                "description": "Fix the root cause in code",
                "pros": ["Fixes root cause", "Long-term solution"],
                "cons": ["More effort", "Requires testing"],
                "effort": "Medium",
                "risk_reduction": "High"
            }
        ]
    
    def _generate_wrappers(self, analysis: Dict, solutions: List[Dict]) -> List[Dict[str, Any]]:
        """Generate wrapper code."""
        wrappers = []
        
        for solution in solutions:
            if solution.get("type") == "wrapper":
                wrapper = self._generate_wrapper_code(analysis, solution)
                wrappers.append(wrapper)
        
        return wrappers
    
    def _generate_wrapper_code(self, analysis: Dict, solution: Dict) -> Dict[str, Any]:
        """Generate specific wrapper code."""
        if not self.llm:
            return self._default_wrapper(analysis, solution)
        
        vuln_type = analysis.get("root_cause", "").upper()
        language = analysis.get("language", "python")
        
        prompt = f"""
        Generate wrapper code for this vulnerability:
        
        Vulnerability Type: {vuln_type}
        Root Cause: {analysis.get('root_cause', 'N/A')}
        Solution: {solution.get('description', 'N/A')}
        Language: {language}
        
        Generate production-ready wrapper code in JSON:
        {{
            "code": "complete_wrapper_code",
            "description": "what_wrapper_does",
            "usage_example": "how_to_use",
            "integration_steps": ["step1", "step2"]
        }}
        
        Code should be:
        - Production-ready
        - Well-documented
        - Secure
        - Easy to integrate
        - Include error handling
        """
        
        try:
            wrapper_code = self.llm.generate_code(prompt)
            return {
                "name": solution.get("name"),
                "code": wrapper_code.get("code", ""),
                "description": wrapper_code.get("description", ""),
                "usage_example": wrapper_code.get("usage_example", ""),
                "integration_steps": wrapper_code.get("integration_steps", [])
            }
        except Exception as e:
            logger.error(f"Wrapper generation failed: {e}")
            return self._default_wrapper(analysis, solution)
    
    def _default_wrapper(self, analysis: Dict, solution: Dict) -> Dict[str, Any]:
        """Default wrapper when LLM unavailable."""
        # Generate basic wrapper based on vulnerability type
        vuln_type = analysis.get("root_cause", "").upper()
        
        if "SQL" in vuln_type or "INJECTION" in vuln_type:
            code = self._sql_injection_wrapper()
        elif "XSS" in vuln_type:
            code = self._xss_wrapper()
        else:
            code = self._generic_wrapper()
        
        return {
            "name": solution.get("name", "Security Wrapper"),
            "code": code,
            "description": "Security wrapper with input validation",
            "usage_example": "# Use wrapper instead of direct function call",
            "integration_steps": [
                "1. Copy wrapper code to your project",
                "2. Replace direct function calls with wrapper",
                "3. Test thoroughly"
            ]
        }
    
    def _sql_injection_wrapper(self) -> str:
        """Generate SQL injection wrapper."""
        return '''def safe_query_executor(query_template: str, params: dict, connection):
    """
    Safe SQL query executor wrapper.
    Prevents SQL injection by using parameterized queries.
    """
    import re
    
    # Validate query template
    dangerous = ['DROP', 'DELETE', 'TRUNCATE', 'ALTER', 'CREATE']
    if any(pattern in query_template.upper() for pattern in dangerous):
        raise SecurityException("Dangerous SQL pattern detected")
    
    # Sanitize parameters
    sanitized = {}
    for key, value in params.items():
        if isinstance(value, str):
            # Remove SQL injection patterns
            value = re.sub(r"[';--]", "", value)
            value = value[:1000]  # Limit length
        sanitized[key] = value
    
    # Execute parameterized query
    try:
        result = connection.execute(query_template, sanitized)
        return result
    except Exception as e:
        logger.error(f"Query failed: {e}")
        raise'''
    
    def _xss_wrapper(self) -> str:
        """Generate XSS wrapper."""
        return '''def safe_render(user_input: str) -> str:
    """
    Safe render wrapper.
    Prevents XSS by escaping HTML.
    """
    import html
    
    # Escape HTML
    escaped = html.escape(user_input)
    
    # Remove script tags
    escaped = re.sub(r'<script[^>]*>.*?</script>', '', escaped, flags=re.IGNORECASE)
    
    return escaped'''
    
    def _generic_wrapper(self) -> str:
        """Generate generic security wrapper."""
        return '''def safe_execute(func, *args, **kwargs):
    """
    Generic security wrapper.
    Validates inputs before execution.
    """
    # Validate inputs
    for arg in args:
        if isinstance(arg, str):
            # Check for dangerous patterns
            if any(pattern in arg for pattern in ['<script', 'eval(', 'exec(']):
                raise SecurityException("Dangerous pattern detected")
    
    # Execute function
    try:
        return func(*args, **kwargs)
    except Exception as e:
        logger.error(f"Execution failed: {e}")
        raise'''
    
    def _generate_tests(self, wrappers: List[Dict]) -> List[Dict[str, Any]]:
        """Generate test code for wrappers."""
        tests = []
        
        for wrapper in wrappers:
            test = {
                "wrapper": wrapper.get("name"),
                "tests": self._generate_test_code(wrapper),
                "test_scenarios": [
                    "Normal input",
                    "Malicious input",
                    "Edge cases",
                    "Performance"
                ]
            }
            tests.append(test)
        
        return tests
    
    def _generate_test_code(self, wrapper: Dict) -> str:
        """Generate test code for wrapper."""
        return f'''import unittest

class Test{wrapper.get("name", "Wrapper").replace(" ", "")}(unittest.TestCase):
    """Tests for {wrapper.get("name", "wrapper")}."""
    
    def test_normal_input(self):
        """Test with normal input."""
        # Test implementation
        pass
    
    def test_malicious_input(self):
        """Test with malicious input."""
        # Test that malicious input is blocked
        pass
    
    def test_edge_cases(self):
        """Test edge cases."""
        # Test boundary conditions
        pass
'''
    
    def _generate_guide(self, solutions: List[Dict], wrappers: List[Dict]) -> str:
        """Generate implementation guide."""
        guide = f"""# Implementation Guide

## Solutions Available

{json.dumps(solutions, indent=2)}

## Wrappers Generated

{len(wrappers)} wrapper(s) generated.

## Implementation Steps

1. Review solutions and select appropriate one
2. Review wrapper code
3. Integrate wrapper into codebase
4. Run tests
5. Deploy and monitor

## Next Steps

- Test wrappers in development environment
- Review code with security team
- Deploy to production
- Monitor for issues
"""
        
        return guide



