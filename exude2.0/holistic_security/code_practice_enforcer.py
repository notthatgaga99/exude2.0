"""
Code Practice Enforcer
Identifies best practices to enforce and translates library calls
Uses open source APIs for high information density
"""

import logging
import requests
import ast
from typing import Dict, List, Any, Optional, Set
from pathlib import Path
import json
import re

logger = logging.getLogger(__name__)


class CodePracticeEnforcer:
    """
    Enforces best code practices by:
    1. Identifying library calls
    2. Translating what they do
    3. Checking against best practices
    4. Suggesting improvements
    """
    
    # Open source APIs for high information density
    API_SOURCES = {
        "pypi": "https://pypi.org/pypi/{package}/json",  # PyPI package info
        "libraries_io": "https://libraries.io/api/pypi/{package}",  # Libraries.io (if available)
        "github": "https://api.github.com/repos/{owner}/{repo}/readme",  # GitHub README
        "owasp": None,  # OWASP guidelines (static knowledge base)
    }
    
    # Best practices database (can be enhanced with API data)
    BEST_PRACTICES = {
        "database": {
            "sqlalchemy": {
                "good": ["session.execute(text('SELECT ...'), params)", "session.query(Model)"],
                "bad": ["session.execute(f'SELECT ... {var}')", "session.execute('SELECT ...' + var)"],
                "reason": "Use parameterized queries to prevent SQL injection"
            },
            "psycopg2": {
                "good": ["cursor.execute('SELECT ...', (param,))", "cursor.execute('SELECT ...', [param])"],
                "bad": ["cursor.execute(f'SELECT ... {var}')", "cursor.execute('SELECT ...' + var)"],
                "reason": "Use parameterized queries"
            },
            "sqlite3": {
                "good": ["cursor.execute('SELECT ...', (param,))"],
                "bad": ["cursor.execute(f'SELECT ... {var}')"],
                "reason": "Use parameterized queries"
            }
        },
        "web_framework": {
            "flask": {
                "good": ["request.args.get('key')", "escape(user_input)", "Markup(escape(user_input))"],
                "bad": ["request.args.get('key', raw=True)", "Markup(user_input)"],
                "reason": "Sanitize user input to prevent XSS"
            },
            "django": {
                "good": ["request.GET.get('key')", "escape(user_input)", "mark_safe(escape(user_input))"],
                "bad": ["request.GET['key']", "mark_safe(user_input)"],
                "reason": "Sanitize user input"
            }
        },
        "authentication": {
            "flask_login": {
                "good": ["login_user(user, remember=False)", "logout_user()"],
                "bad": ["login_user(user, remember=True)", "session['user_id'] = user.id"],
                "reason": "Use secure session management"
            },
            "django.contrib.auth": {
                "good": ["authenticate(username, password)", "login(request, user)"],
                "bad": ["User.objects.get(username=username, password=password)"],
                "reason": "Use built-in authentication, never store plain passwords"
            }
        },
        "cryptography": {
            "cryptography": {
                "good": ["Fernet(key).encrypt(data)", "hashlib.pbkdf2_hmac('sha256', password, salt, 100000)"],
                "bad": ["hashlib.md5(password)", "hashlib.sha1(password)", "base64.encode(password)"],
                "reason": "Use strong encryption, avoid weak hashes"
            }
        },
        "serialization": {
            "pickle": {
                "good": ["pickle.loads(data) with trusted source"],
                "bad": ["pickle.loads(user_input)", "pickle.load(file_from_user)"],
                "reason": "Never unpickle untrusted data - security risk"
            },
            "yaml": {
                "good": ["yaml.safe_load(data)"],
                "bad": ["yaml.load(data)", "yaml.unsafe_load(data)"],
                "reason": "Use safe_load to prevent code execution"
            }
        }
    }
    
    def __init__(self):
        """Initialize code practice enforcer"""
        self.best_practices = self.BEST_PRACTICES
        self.library_cache = {}  # Cache library information
    
    def analyze_codebase(self, codebase_path: str) -> Dict[str, Any]:
        """
        Analyze codebase for best practices
        
        Args:
            codebase_path: Path to codebase
        
        Returns:
            Analysis results with best practices violations and suggestions
        """
        violations = []
        suggestions = []
        library_usage = {}
        
        # Find all Python files
        codebase = Path(codebase_path)
        python_files = list(codebase.rglob("*.py"))
        
        logger.info(f"Analyzing {len(python_files)} Python files for best practices")
        
        for file_path in python_files:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    source_code = f.read()
                
                # Parse AST
                tree = ast.parse(source_code, filename=str(file_path))
                
                # Analyze file
                file_analysis = self._analyze_file(tree, str(file_path), source_code)
                
                violations.extend(file_analysis['violations'])
                suggestions.extend(file_analysis['suggestions'])
                
                # Track library usage
                for lib in file_analysis['libraries']:
                    if lib not in library_usage:
                        library_usage[lib] = []
                    library_usage[lib].append(str(file_path))
            
            except SyntaxError as e:
                logger.warning(f"Syntax error in {file_path}: {e}")
                continue
            except Exception as e:
                logger.error(f"Error analyzing {file_path}: {e}")
                continue
        
        # Get library information from APIs
        library_info = self._get_library_information(list(library_usage.keys()))
        
        return {
            'total_files': len(python_files),
            'violations': violations,
            'suggestions': suggestions,
            'library_usage': library_usage,
            'library_information': library_info,
            'summary': self._generate_summary(violations, suggestions)
        }
    
    def _analyze_file(self, tree: ast.AST, file_path: str, source_code: str) -> Dict[str, Any]:
        """Analyze a single file for best practices"""
        violations = []
        suggestions = []
        libraries = set()
        
        # Walk AST to find library calls
        for node in ast.walk(tree):
            # Find imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    lib_name = alias.asname or alias.name
                    libraries.add(alias.name)
                    
                    # Check import best practices
                    violation = self._check_import_practice(alias.name, file_path)
                    if violation:
                        violations.append(violation)
            
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    libraries.add(node.module)
                    
                    # Check import best practices
                    violation = self._check_import_practice(node.module, file_path)
                    if violation:
                        violations.append(violation)
            
            # Find function calls
            elif isinstance(node, ast.Call):
                call_analysis = self._analyze_function_call(node, file_path, source_code)
                if call_analysis['violation']:
                    violations.append(call_analysis['violation'])
                if call_analysis['suggestion']:
                    suggestions.append(call_analysis['suggestion'])
        
        return {
            'violations': violations,
            'suggestions': suggestions,
            'libraries': list(libraries)
        }
    
    def _analyze_function_call(self, node: ast.Call, file_path: str, source_code: str) -> Dict[str, Any]:
        """Analyze a function call for best practices"""
        violation = None
        suggestion = None
        
        # Get function name and context
        func_name = self._get_function_name(node)
        if not func_name:
            return {'violation': None, 'suggestion': None}
        
        # Check against best practices
        for category, practices in self.best_practices.items():
            for library, practice_info in practices.items():
                # Check if this is a call to this library
                if self._is_library_call(node, library, source_code):
                    # Check if it's a bad practice
                    bad_practices = practice_info.get('bad', [])
                    good_practices = practice_info.get('good', [])
                    
                    # Get code snippet
                    code_snippet = self._get_code_snippet(node, source_code)
                    
                    # Check if matches bad practice
                    for bad_pattern in bad_practices:
                        if self._matches_pattern(code_snippet, bad_pattern):
                            violation = {
                                'file_path': file_path,
                                'line': node.lineno,
                                'type': 'bad_practice',
                                'library': library,
                                'category': category,
                                'code': code_snippet,
                                'issue': f"Bad practice: {bad_pattern}",
                                'reason': practice_info.get('reason', ''),
                                'suggestion': self._get_suggestion(library, category, good_practices)
                            }
                            break
                    
                    # Check if matches good practice
                    if not violation:
                        for good_pattern in good_practices:
                            if self._matches_pattern(code_snippet, good_pattern):
                                suggestion = {
                                    'file_path': file_path,
                                    'line': node.lineno,
                                    'type': 'good_practice',
                                    'library': library,
                                    'category': category,
                                    'code': code_snippet,
                                    'note': f"Good practice: {good_pattern}"
                                }
                                break
        
        return {'violation': violation, 'suggestion': suggestion}
    
    def _get_library_information(self, libraries: List[str]) -> Dict[str, Any]:
        """
        Get library information from open source APIs
        
        Uses PyPI API for high information density
        """
        library_info = {}
        
        for library in libraries:
            if library in self.library_cache:
                library_info[library] = self.library_cache[library]
                continue
            
            try:
                # Query PyPI API (free, open source, high information density)
                info = self._query_pypi_api(library)
                if info:
                    library_info[library] = info
                    self.library_cache[library] = info
            except Exception as e:
                logger.debug(f"Could not get info for {library}: {e}")
                library_info[library] = {'error': str(e)}
        
        return library_info
    
    def _query_pypi_api(self, package_name: str) -> Optional[Dict[str, Any]]:
        """
        Query PyPI API for package information
        
        PyPI API provides:
        - Package description
        - Latest version
        - Dependencies
        - Project URLs
        - Author information
        - High information density
        """
        try:
            url = self.API_SOURCES["pypi"].format(package=package_name)
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                # Extract high-value information
                info = {
                    'name': data.get('info', {}).get('name', package_name),
                    'version': data.get('info', {}).get('version', 'unknown'),
                    'description': data.get('info', {}).get('summary', ''),
                    'home_page': data.get('info', {}).get('home_page', ''),
                    'documentation_url': data.get('info', {}).get('project_urls', {}).get('Documentation', ''),
                    'dependencies': data.get('info', {}).get('requires_dist', []),
                    'author': data.get('info', {}).get('author', ''),
                    'license': data.get('info', {}).get('license', ''),
                    'keywords': data.get('info', {}).get('keywords', []),
                    'classifiers': data.get('info', {}).get('classifiers', []),
                    'security_classifiers': [c for c in data.get('info', {}).get('classifiers', []) 
                                           if 'security' in c.lower() or 'vulnerability' in c.lower()]
                }
                
                return info
            
            return None
        
        except Exception as e:
            logger.debug(f"PyPI API query error for {package_name}: {e}")
            return None
    
    def _get_function_name(self, node: ast.Call) -> Optional[str]:
        """Extract function name from AST call node"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return None
    
    def _is_library_call(self, node: ast.Call, library: str, source_code: str) -> bool:
        """Check if call is from specific library"""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                # Check if the object name matches library
                obj_name = node.func.value.id
                # This is simplified - in real implementation, track imports
                return library.lower() in obj_name.lower() or obj_name.lower() in library.lower()
        return False
    
    def _get_code_snippet(self, node: ast.Call, source_code: str, context_lines: int = 2) -> str:
        """Get code snippet around the call"""
        lines = source_code.split('\n')
        start_line = max(0, node.lineno - context_lines - 1)
        end_line = min(len(lines), node.lineno + context_lines)
        return '\n'.join(lines[start_line:end_line])
    
    def _matches_pattern(self, code: str, pattern: str) -> bool:
        """Check if code matches a pattern"""
        # Simple pattern matching (can be enhanced)
        pattern_lower = pattern.lower()
        code_lower = code.lower()
        
        # Extract key parts of pattern
        key_parts = re.findall(r'\w+', pattern_lower)
        
        # Check if all key parts are in code
        return all(part in code_lower for part in key_parts if len(part) > 2)
    
    def _check_import_practice(self, library: str, file_path: str) -> Optional[Dict]:
        """Check import best practices"""
        # Check for known insecure libraries
        insecure_libs = ['pickle', 'yaml', 'eval', 'exec']
        
        if library in insecure_libs:
            return {
                'file_path': file_path,
                'type': 'insecure_import',
                'library': library,
                'issue': f"Importing {library} - use secure alternatives",
                'suggestion': self._get_secure_alternative(library)
            }
        
        return None
    
    def _get_secure_alternative(self, library: str) -> str:
        """Get secure alternative for library"""
        alternatives = {
            'pickle': 'Use json or secure serialization',
            'yaml': 'Use yaml.safe_load instead of yaml.load',
            'eval': 'Never use eval() - use AST parsing or safe evaluation',
            'exec': 'Never use exec() - use safe code execution'
        }
        return alternatives.get(library, 'Use secure alternative')
    
    def _get_suggestion(self, library: str, category: str, good_practices: List[str]) -> str:
        """Get suggestion for good practice"""
        if good_practices:
            return f"Use: {good_practices[0]}"
        return f"Follow {library} best practices for {category}"
    
    def _generate_summary(self, violations: List[Dict], suggestions: List[Dict]) -> Dict[str, Any]:
        """Generate summary of analysis"""
        violation_by_type = {}
        for v in violations:
            v_type = v.get('type', 'unknown')
            violation_by_type[v_type] = violation_by_type.get(v_type, 0) + 1
        
        return {
            'total_violations': len(violations),
            'total_suggestions': len(suggestions),
            'violations_by_type': violation_by_type,
            'critical_violations': [v for v in violations if 'sql' in v.get('issue', '').lower() or 
                                   'injection' in v.get('issue', '').lower()],
            'good_practices_found': len(suggestions)
        }


class LibraryCallTranslator:
    """
    Translates library calls to understand what they do
    Uses PyPI API and AST analysis
    """
    
    def __init__(self):
        """Initialize library call translator"""
        self.pypi_cache = {}
        self.function_docs = {}
    
    def translate_call(self, call_node: ast.Call, source_code: str) -> Dict[str, Any]:
        """
        Translate a library call to understand what it does
        
        Args:
            call_node: AST Call node
            source_code: Source code for context
        
        Returns:
            Translation with function purpose, security implications, best practices
        """
        func_name = self._get_function_name(call_node)
        library = self._identify_library(call_node, source_code)
        
        translation = {
            'function': func_name,
            'library': library,
            'purpose': 'unknown',
            'security_implications': [],
            'best_practices': [],
            'documentation_url': None
        }
        
        if library:
            # Get library information
            lib_info = self._get_library_info(library)
            if lib_info:
                translation['library_info'] = lib_info
                translation['documentation_url'] = lib_info.get('documentation_url')
            
            # Analyze function
            func_analysis = self._analyze_function(func_name, library)
            translation.update(func_analysis)
        
        return translation
    
    def _identify_library(self, node: ast.Call, source_code: str) -> Optional[str]:
        """Identify which library the call belongs to"""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                # Check imports in source code
                tree = ast.parse(source_code)
                for stmt in ast.walk(tree):
                    if isinstance(stmt, ast.Import):
                        for alias in stmt.names:
                            if alias.asname == node.func.value.id:
                                return alias.name
                    elif isinstance(stmt, ast.ImportFrom):
                        if stmt.module:
                            return stmt.module
        
        return None
    
    def _get_library_info(self, library: str) -> Optional[Dict]:
        """Get library information from PyPI"""
        if library in self.pypi_cache:
            return self.pypi_cache[library]
        
        try:
            url = f"https://pypi.org/pypi/{library}/json"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                info = {
                    'name': data.get('info', {}).get('name', library),
                    'description': data.get('info', {}).get('summary', ''),
                    'documentation_url': data.get('info', {}).get('project_urls', {}).get('Documentation', ''),
                    'home_page': data.get('info', {}).get('home_page', ''),
                    'version': data.get('info', {}).get('version', '')
                }
                self.pypi_cache[library] = info
                return info
        
        except Exception as e:
            logger.debug(f"Error getting library info for {library}: {e}")
        
        return None
    
    def _analyze_function(self, func_name: str, library: str) -> Dict[str, Any]:
        """Analyze function for security implications"""
        analysis = {
            'purpose': 'unknown',
            'security_implications': [],
            'best_practices': []
        }
        
        # Known security-sensitive functions
        security_functions = {
            'execute': {
                'purpose': 'Executes database query',
                'security_implications': ['SQL injection if not parameterized'],
                'best_practices': ['Use parameterized queries', 'Never use string formatting']
            },
            'eval': {
                'purpose': 'Evaluates Python expression',
                'security_implications': ['Code execution vulnerability', 'Never use with user input'],
                'best_practices': ['Never use eval()', 'Use AST parsing or safe evaluation']
            },
            'loads': {
                'purpose': 'Deserializes data',
                'security_implications': ['Code execution if untrusted data', 'Pickle is unsafe'],
                'best_practices': ['Use safe_load for YAML', 'Never unpickle untrusted data']
            },
            'render_template_string': {
                'purpose': 'Renders template from string',
                'security_implications': ['Template injection if user input'],
                'best_practices': ['Sanitize user input', 'Use render_template with files']
            }
        }
        
        func_key = func_name.lower()
        for key, info in security_functions.items():
            if key in func_key:
                analysis.update(info)
                break
        
        return analysis
    
    def _get_function_name(self, node: ast.Call) -> Optional[str]:
        """Extract function name"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return None


def main():
    """Test code practice enforcer"""
    enforcer = CodePracticeEnforcer()
    
    # Analyze codebase
    results = enforcer.analyze_codebase("/path/to/codebase")
    
    print(f"Total violations: {results['total_violations']}")
    print(f"Total suggestions: {results['total_suggestions']}")
    print(f"\nViolations:")
    for v in results['violations'][:10]:
        print(f"  - {v['file_path']}:{v['line']} - {v['issue']}")


if __name__ == "__main__":
    main()


