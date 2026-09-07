"""Static security checks for AST nodes."""

import ast
import os
import logging
from typing import List, Dict, Any
from pathlib import Path

logger = logging.getLogger(__name__)


class StaticSecurityChecker:
    """Static security checker for AST nodes."""
    
    # Insecure patterns to detect
    INSECURE_PATTERNS = {
        "eval": {
            "severity": "HIGH",
            "description": "Use of eval() can lead to code injection vulnerabilities",
            "cwe": "CWE-95"
        },
        "exec": {
            "severity": "HIGH",
            "description": "Use of exec() can lead to code injection vulnerabilities",
            "cwe": "CWE-95"
        },
        "pickle.loads": {
            "severity": "HIGH",
            "description": "Use of pickle.loads() can lead to deserialization vulnerabilities",
            "cwe": "CWE-502"
        },
        "pickle.load": {
            "severity": "HIGH",
            "description": "Use of pickle.load() can lead to deserialization vulnerabilities",
            "cwe": "CWE-502"
        },
        "subprocess": {
            "severity": "MEDIUM",
            "description": "Use of subprocess can lead to command injection if input is not sanitized",
            "cwe": "CWE-78"
        },
        "os.system": {
            "severity": "HIGH",
            "description": "Use of os.system() can lead to command injection vulnerabilities",
            "cwe": "CWE-78"
        },
        "shell": {
            "severity": "HIGH",
            "description": "Use of shell=True in subprocess can lead to command injection",
            "cwe": "CWE-78"
        },
        "open": {
            "severity": "MEDIUM",
            "description": "Use of open() with user input can lead to path traversal vulnerabilities",
            "cwe": "CWE-22"
        }
    }
    
    def check_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Check a single file for security issues.
        
        Args:
            file_path: Path to Python file
            
        Returns:
            List of security findings
        """
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code, filename=file_path)
            
            # Walk through AST
            for node in ast.walk(tree):
                # Check for eval/exec
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                        if func_name in ["eval", "exec"]:
                            findings.append({
                                "line": node.lineno,
                                "column": node.col_offset,
                                "type": "use_of_eval_exec",
                                "severity": self.INSECURE_PATTERNS[func_name]["severity"],
                                "description": self.INSECURE_PATTERNS[func_name]["description"],
                                "cwe": self.INSECURE_PATTERNS[func_name]["cwe"],
                                "code_snippet": self._get_code_snippet(source_code, node.lineno)
                            })
                    
                    # Check for pickle.loads/pickle.load
                    if isinstance(node.func, ast.Attribute):
                        if isinstance(node.func.value, ast.Name):
                            if node.func.value.id == "pickle":
                                if node.func.attr in ["loads", "load"]:
                                    findings.append({
                                        "line": node.lineno,
                                        "column": node.col_offset,
                                        "type": f"use_of_pickle_{node.func.attr}",
                                        "severity": self.INSECURE_PATTERNS[f"pickle.{node.func.attr}"]["severity"],
                                        "description": self.INSECURE_PATTERNS[f"pickle.{node.func.attr}"]["description"],
                                        "cwe": self.INSECURE_PATTERNS[f"pickle.{node.func.attr}"]["cwe"],
                                        "code_snippet": self._get_code_snippet(source_code, node.lineno)
                                    })
                    
                    # Check for os.system
                    if isinstance(node.func, ast.Attribute):
                        if isinstance(node.func.value, ast.Name):
                            if node.func.value.id == "os" and node.func.attr == "system":
                                findings.append({
                                    "line": node.lineno,
                                    "column": node.col_offset,
                                    "type": "use_of_os_system",
                                    "severity": self.INSECURE_PATTERNS["os.system"]["severity"],
                                    "description": self.INSECURE_PATTERNS["os.system"]["description"],
                                    "cwe": self.INSECURE_PATTERNS["os.system"]["cwe"],
                                    "code_snippet": self._get_code_snippet(source_code, node.lineno)
                                })
                    
                    # Check for subprocess with shell=True
                    if isinstance(node.func, ast.Attribute):
                        if isinstance(node.func.value, ast.Name):
                            if node.func.value.id == "subprocess":
                                # Check for shell=True in keyword arguments
                                for keyword in node.keywords:
                                    if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
                                        if keyword.value.value is True:
                                            findings.append({
                                                "line": node.lineno,
                                                "column": node.col_offset,
                                                "type": "subprocess_shell_true",
                                                "severity": self.INSECURE_PATTERNS["shell"]["severity"],
                                                "description": self.INSECURE_PATTERNS["shell"]["description"],
                                                "cwe": self.INSECURE_PATTERNS["shell"]["cwe"],
                                                "code_snippet": self._get_code_snippet(source_code, node.lineno)
                                            })
                
                # Check for open() with user input (simplified check)
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == "open":
                        # Check if first argument is a variable (could be user input)
                        if len(node.args) > 0:
                            if isinstance(node.args[0], ast.Name):
                                findings.append({
                                    "line": node.lineno,
                                    "column": node.col_offset,
                                    "type": "unvalidated_open",
                                    "severity": self.INSECURE_PATTERNS["open"]["severity"],
                                    "description": self.INSECURE_PATTERNS["open"]["description"],
                                    "cwe": self.INSECURE_PATTERNS["open"]["cwe"],
                                    "code_snippet": self._get_code_snippet(source_code, node.lineno)
                                })
        
        except SyntaxError as e:
            logger.error(f"Syntax error in {file_path}: {e}")
            findings.append({
                "line": e.lineno or 0,
                "column": e.offset or 0,
                "type": "syntax_error",
                "severity": "HIGH",
                "description": f"Syntax error: {str(e)}",
                "cwe": None,
                "code_snippet": None
            })
        except Exception as e:
            logger.error(f"Error checking {file_path}: {e}")
        
        return findings
    
    def check_directory(self, directory_path: str) -> Dict[str, Any]:
        """Check all Python files in a directory.
        
        Args:
            directory_path: Path to directory
            
        Returns:
            Dictionary with findings per file
        """
        all_findings = {}
        
        for root, dirs, files in os.walk(directory_path):
            # Skip hidden directories
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            
            for file in files:
                if file.endswith('.py'):
                    file_path = os.path.join(root, file)
                    findings = self.check_file(file_path)
                    if findings:
                        all_findings[file_path] = findings
        
        return {
            "directory_path": directory_path,
            "findings": all_findings,
            "total_files_checked": sum(1 for f in all_findings.values() if f),
            "total_findings": sum(len(f) for f in all_findings.values())
        }
    
    def _get_code_snippet(self, source_code: str, line_number: int, context_lines: int = 2) -> str:
        """Get code snippet around a line number.
        
        Args:
            source_code: Full source code
            line_number: Line number of interest
            context_lines: Number of context lines to include
            
        Returns:
            Code snippet string
        """
        lines = source_code.split('\n')
        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)
        
        snippet_lines = []
        for i in range(start, end):
            marker = ">>> " if i == line_number - 1 else "    "
            snippet_lines.append(f"{marker}{i+1:4d} | {lines[i]}")
        
        return '\n'.join(snippet_lines)


def check_codebase(codebase_path: str) -> Dict[str, Any]:
    """Check a codebase (file or directory) for security issues.
    
    Args:
        codebase_path: Path to Python file or directory
        
    Returns:
        Dictionary with security findings
    """
    checker = StaticSecurityChecker()
    path = Path(codebase_path)
    
    if path.is_file():
        findings = checker.check_file(str(path))
        return {
            "file_path": str(path),
            "findings": findings,
            "total_findings": len(findings)
        }
    elif path.is_dir():
        return checker.check_directory(str(path))
    else:
        raise ValueError(f"Invalid path: {codebase_path}")

