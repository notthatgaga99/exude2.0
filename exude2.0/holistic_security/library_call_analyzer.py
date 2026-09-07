"""
Library Call Analyzer
Translates library calls to understand what they do
Uses PyPI API for high information density
"""

import logging
import requests
import ast
from typing import Dict, List, Any, Optional
import json

logger = logging.getLogger(__name__)


class LibraryCallAnalyzer:
    """
    Analyzes library calls to:
    1. Understand what they do
    2. Identify security implications
    3. Check against best practices
    4. Provide documentation links
    """
    
    # PyPI API (free, open source, high information density)
    PYPI_API = "https://pypi.org/pypi/{package}/json"
    
    # Function security database (enhanced with API data)
    FUNCTION_SECURITY_DB = {
        'database': {
            'cursor.execute': {
                'purpose': 'Executes SQL query',
                'security': 'HIGH',
                'implications': ['SQL injection if not parameterized'],
                'best_practice': 'Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                'bad_example': 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
                'good_example': 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
            },
            'db.execute': {
                'purpose': 'Executes database query',
                'security': 'HIGH',
                'implications': ['SQL injection if not parameterized'],
                'best_practice': 'Use parameterized queries or ORM'
            }
        },
        'serialization': {
            'pickle.loads': {
                'purpose': 'Deserializes Python object',
                'security': 'CRITICAL',
                'implications': ['Code execution vulnerability', 'Never use with untrusted data'],
                'best_practice': 'Never use pickle.loads() with user input. Use json.loads() or yaml.safe_load()',
                'bad_example': 'pickle.loads(user_input)',
                'good_example': 'json.loads(user_input)'
            },
            'yaml.load': {
                'purpose': 'Loads YAML data',
                'security': 'HIGH',
                'implications': ['Code execution if unsafe_load used'],
                'best_practice': 'Use yaml.safe_load() instead',
                'bad_example': 'yaml.load(user_input)',
                'good_example': 'yaml.safe_load(user_input)'
            }
        },
        'evaluation': {
            'eval': {
                'purpose': 'Evaluates Python expression',
                'security': 'CRITICAL',
                'implications': ['Code execution vulnerability'],
                'best_practice': 'Never use eval(). Use AST parsing or safe evaluation',
                'bad_example': 'eval(user_input)',
                'good_example': 'ast.literal_eval(user_input)  # For safe evaluation'
            },
            'exec': {
                'purpose': 'Executes Python code',
                'security': 'CRITICAL',
                'implications': ['Code execution vulnerability'],
                'best_practice': 'Never use exec(). Use safe alternatives',
                'bad_example': 'exec(user_input)',
                'good_example': 'Use safe code execution or sandboxing'
            }
        },
        'web_framework': {
            'flask.request.args.get': {
                'purpose': 'Gets query parameter',
                'security': 'MEDIUM',
                'implications': ['XSS if not sanitized', 'SQL injection if used in queries'],
                'best_practice': 'Sanitize and validate user input',
                'good_example': 'user_input = escape(request.args.get("key"))'
            },
            'django.request.GET': {
                'purpose': 'Gets GET parameter',
                'security': 'MEDIUM',
                'implications': ['XSS if not sanitized'],
                'best_practice': 'Use Django forms and validation'
            }
        }
    }
    
    def __init__(self):
        """Initialize library call analyzer"""
        self.pypi_cache = {}
        self.function_cache = {}
    
    def analyze_call(self, call_node: ast.Call, source_code: str, file_path: str) -> Dict[str, Any]:
        """
        Analyze a library call
        
        Args:
            call_node: AST Call node
            source_code: Source code for context
            file_path: File path
        
        Returns:
            Analysis with purpose, security, best practices
        """
        func_name = self._get_function_name(call_node)
        library = self._identify_library(call_node, source_code)
        code_snippet = self._get_code_snippet(call_node, source_code)
        
        analysis = {
            'function': func_name,
            'library': library,
            'file_path': file_path,
            'line': call_node.lineno,
            'code_snippet': code_snippet,
            'purpose': 'unknown',
            'security_level': 'UNKNOWN',
            'security_implications': [],
            'best_practices': [],
            'documentation_url': None,
            'library_info': None
        }
        
        # Get library information from PyPI
        if library:
            lib_info = self._get_pypi_info(library)
            if lib_info:
                analysis['library_info'] = lib_info
                analysis['documentation_url'] = lib_info.get('documentation_url')
        
        # Analyze function
        func_analysis = self._analyze_function_security(func_name, library)
        analysis.update(func_analysis)
        
        return analysis
    
    def _get_pypi_info(self, package: str) -> Optional[Dict[str, Any]]:
        """
        Get package information from PyPI API
        
        PyPI provides high information density:
        - Description
        - Documentation URL
        - Dependencies
        - Version info
        - Project URLs
        - Classifiers (including security-related)
        """
        if package in self.pypi_cache:
            return self.pypi_cache[package]
        
        try:
            url = self.PYPI_API.format(package=package)
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                info = data.get('info', {})
                
                # Extract high-value information
                pypi_info = {
                    'name': info.get('name', package),
                    'version': info.get('version', 'unknown'),
                    'description': info.get('summary', ''),
                    'full_description': info.get('description', ''),
                    'home_page': info.get('home_page', ''),
                    'documentation_url': info.get('project_urls', {}).get('Documentation', ''),
                    'bug_tracker': info.get('project_urls', {}).get('Bug Tracker', ''),
                    'source_code': info.get('project_urls', {}).get('Source', ''),
                    'dependencies': info.get('requires_dist', []),
                    'author': info.get('author', ''),
                    'license': info.get('license', ''),
                    'keywords': info.get('keywords', []),
                    'classifiers': info.get('classifiers', []),
                    'security_classifiers': [
                        c for c in info.get('classifiers', [])
                        if any(term in c.lower() for term in ['security', 'vulnerability', 'cve', 'safe'])
                    ],
                    'downloads': data.get('urls', [])
                }
                
                self.pypi_cache[package] = pypi_info
                return pypi_info
            
            return None
        
        except Exception as e:
            logger.debug(f"PyPI API error for {package}: {e}")
            return None
    
    def _analyze_function_security(self, func_name: str, library: str) -> Dict[str, Any]:
        """Analyze function for security implications"""
        analysis = {
            'purpose': 'unknown',
            'security_level': 'UNKNOWN',
            'security_implications': [],
            'best_practices': [],
            'good_example': None,
            'bad_example': None
        }
        
        # Search function security database
        func_key = func_name.lower()
        
        for category, functions in self.FUNCTION_SECURITY_DB.items():
            for func_key_db, func_info in functions.items():
                if func_key_db.lower() in func_key or func_key in func_key_db.lower():
                    analysis.update({
                        'purpose': func_info.get('purpose', 'unknown'),
                        'security_level': func_info.get('security', 'UNKNOWN'),
                        'security_implications': func_info.get('implications', []),
                        'best_practices': [func_info.get('best_practice', '')],
                        'good_example': func_info.get('good_example'),
                        'bad_example': func_info.get('bad_example')
                    })
                    break
        
        return analysis
    
    def _identify_library(self, node: ast.Call, source_code: str) -> Optional[str]:
        """Identify library from call node"""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                # Parse source to find imports
                try:
                    tree = ast.parse(source_code)
                    for stmt in ast.walk(tree):
                        if isinstance(stmt, ast.Import):
                            for alias in stmt.names:
                                if alias.asname == node.func.value.id:
                                    return alias.name
                        elif isinstance(stmt, ast.ImportFrom):
                            if stmt.module and any(alias.name == node.func.attr for alias in stmt.names):
                                return stmt.module
                except:
                    pass
        
        return None
    
    def _get_function_name(self, node: ast.Call) -> Optional[str]:
        """Extract function name"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return None
    
    def _get_code_snippet(self, node: ast.Call, source_code: str, context: int = 2) -> str:
        """Get code snippet"""
        lines = source_code.split('\n')
        start = max(0, node.lineno - context - 1)
        end = min(len(lines), node.lineno + context)
        return '\n'.join(lines[start:end])


def main():
    """Test library call analyzer"""
    analyzer = LibraryCallAnalyzer()
    
    # Example: Analyze a call
    code = """
import sqlite3
conn = sqlite3.connect('db.sqlite')
cursor = conn.cursor()
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""
    
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            analysis = analyzer.analyze_call(node, code, "test.py")
            print(json.dumps(analysis, indent=2))
            break


if __name__ == "__main__":
    main()


