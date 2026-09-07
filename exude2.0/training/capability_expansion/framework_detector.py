"""Framework Detection Module - Expand capabilities for framework-aware analysis.

DESIGN DECISION: Detect frameworks and apply framework-specific security rules
to leverage the 24B model's understanding of different frameworks.
"""

import ast
import re
from typing import Dict, List, Optional, Set
from pathlib import Path


class FrameworkDetector:
    """Detect web frameworks and apply framework-specific analysis."""
    
    # Framework indicators
    FRAMEWORK_INDICATORS = {
        "django": {
            "imports": ["django", "django.db", "django.http", "django.views"],
            "patterns": [r"from django\.", r"import django", r"Django", r"settings\.py"],
            "files": ["settings.py", "urls.py", "views.py", "models.py", "wsgi.py"]
        },
        "flask": {
            "imports": ["flask", "flask.Flask"],
            "patterns": [r"from flask import", r"Flask\(\)", r"@app\.route"],
            "files": ["app.py", "application.py"]
        },
        "fastapi": {
            "imports": ["fastapi", "fastapi.FastAPI", "pydantic"],
            "patterns": [r"from fastapi import", r"FastAPI\(\)", r"@app\.", r"Depends\("],
            "files": ["main.py", "api.py"]
        },
        "sqlalchemy": {
            "imports": ["sqlalchemy", "sqlalchemy.orm"],
            "patterns": [r"from sqlalchemy", r"create_engine", r"Session", r"Base"],
            "files": []
        },
        "pydantic": {
            "imports": ["pydantic", "pydantic.BaseModel"],
            "patterns": [r"from pydantic import", r"BaseModel", r"Field\("],
            "files": []
        }
    }
    
    # Framework-specific vulnerability patterns
    FRAMEWORK_VULNERABILITIES = {
        "django": {
            "sql_injection": [
                "raw()", "extra()", ".execute()", "connection.cursor()",
                "format() in queries", "f-strings in queries"
            ],
            "xss": ["mark_safe()", "|safe filter", "autoescape off"],
            "csrf": ["@csrf_exempt", "csrf_exempt()"],
            "mass_assignment": ["Model.objects.create(**request.POST)", "Model(**data)"]
        },
        "flask": {
            "sql_injection": ["db.execute()", "cursor.execute()", "f-strings in queries"],
            "xss": ["Markup()", "|safe", "render_template_string()"],
            "session": ["session", "flask.session", "SECRET_KEY"],
            "command_injection": ["subprocess", "os.system", "shell=True"]
        },
        "fastapi": {
            "sql_injection": ["text()", "execute()", "f-strings"],
            "injection": ["Depends()", "dependency injection"],
            "mass_assignment": [".dict()", "**data", "Pydantic models"],
            "graphql": ["GraphQL", "graphene"]
        }
    }
    
    def __init__(self):
        """Initialize framework detector."""
        self.detected_frameworks: Set[str] = set()
        self.framework_context: Dict[str, Any] = {}
    
    def detect_framework(self, codebase_path: Path) -> Dict[str, Any]:
        """Detect frameworks in codebase.
        
        DESIGN DECISION: Multi-signal detection (imports, patterns, files)
        for accurate framework identification.
        
        Args:
            codebase_path: Path to codebase directory or file
            
        Returns:
            Dictionary with detected frameworks and confidence
        """
        if codebase_path.is_file():
            files = [codebase_path]
        else:
            files = list(codebase_path.rglob("*.py"))
        
        framework_scores = {fw: 0 for fw in self.FRAMEWORK_INDICATORS.keys()}
        
        for file_path in files:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Check imports
                tree = ast.parse(content, filename=str(file_path))
                imports = self._extract_imports(tree)
                
                # Check patterns
                patterns_found = self._check_patterns(content)
                
                # Check file names
                file_indicators = self._check_file_names(file_path)
                
                # Score frameworks
                for framework, indicators in self.FRAMEWORK_INDICATORS.items():
                    # Import matches
                    for imp in imports:
                        if any(ind in imp for ind in indicators["imports"]):
                            framework_scores[framework] += 3
                    
                    # Pattern matches
                    for pattern in indicators["patterns"]:
                        if re.search(pattern, content):
                            framework_scores[framework] += 2
                    
                    # File name matches
                    if file_path.name in indicators["files"]:
                        framework_scores[framework] += 5
                
            except Exception as e:
                continue
        
        # Determine detected frameworks (score > 5)
        detected = {
            fw: score for fw, score in framework_scores.items()
            if score > 5
        }
        
        self.detected_frameworks = set(detected.keys())
        
        return {
            "frameworks": detected,
            "primary_framework": max(detected.items(), key=lambda x: x[1])[0] if detected else None,
            "confidence": "high" if max(detected.values()) > 10 else "medium" if detected else "low"
        }
    
    def _extract_imports(self, tree: ast.AST) -> List[str]:
        """Extract import statements from AST."""
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)
        return imports
    
    def _check_patterns(self, content: str) -> List[str]:
        """Check for framework-specific patterns."""
        patterns_found = []
        for framework, indicators in self.FRAMEWORK_INDICATORS.items():
            for pattern in indicators["patterns"]:
                if re.search(pattern, content):
                    patterns_found.append(pattern)
        return patterns_found
    
    def _check_file_names(self, file_path: Path) -> List[str]:
        """Check if file names indicate frameworks."""
        indicators = []
        for framework, config in self.FRAMEWORK_INDICATORS.items():
            if file_path.name in config["files"]:
                indicators.append(framework)
        return indicators
    
    def get_framework_specific_rules(self, framework: str) -> Dict[str, List[str]]:
        """Get framework-specific vulnerability patterns.
        
        DESIGN DECISION: Return framework-specific rules for targeted analysis.
        """
        return self.FRAMEWORK_VULNERABILITIES.get(framework, {})
    
    def enhance_prompt_with_framework(self, prompt: str, framework: str) -> str:
        """Enhance prompt with framework-specific context.
        
        DESIGN DECISION: Add framework context to prompts for better model understanding.
        """
        framework_rules = self.get_framework_specific_rules(framework)
        
        framework_context = f"""
FRAMEWORK CONTEXT:
- Detected Framework: {framework}
- Framework-Specific Vulnerabilities to Check:
"""
        
        for vuln_type, patterns in framework_rules.items():
            framework_context += f"  - {vuln_type}: {', '.join(patterns)}\n"
        
        enhanced_prompt = f"""{framework_context}

{prompt}

Remember to check for {framework}-specific vulnerabilities and patterns."""
        
        return enhanced_prompt

